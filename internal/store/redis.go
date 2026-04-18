package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	keyBanPrefix   = "waf:ban:"
	keyAllowPrefix = "waf:allow:"
	keyRLPrefix    = "waf:rl:"
	keyBanSet      = "waf:ban:set"
	keyAllowSet    = "waf:allow:set"
	keyEvents      = "waf:events"
	keyFailPrefix  = "waf:fail:"
	keyCustomRules = "waf:rules:custom"
)

type Store struct{ rdb *redis.Client }

type BanEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type Event struct {
	Time    time.Time         `json:"time"`
	IP      string            `json:"ip"`
	Method  string            `json:"method"`
	Host    string            `json:"host"`
	Path    string            `json:"path"`
	Status  int               `json:"status"`
	Action  string            `json:"action"`
	Reason  string            `json:"reason"`
	RuleID  int               `json:"rule_id,omitempty"`
	Country string            `json:"country,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
}

func New(addr, password string, db int) (*Store, error) {
	rdb := redis.NewClient(&redis.Options{Addr: addr, Password: password, DB: db})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("redis ping: %w", err)
	}
	return &Store{rdb: rdb}, nil
}

func (s *Store) Client() *redis.Client { return s.rdb }

func (s *Store) Ban(ctx context.Context, e BanEntry, ttl time.Duration) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, keyBanPrefix+e.IP, data, ttl)
	pipe.SAdd(ctx, keyBanSet, e.IP)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *Store) Unban(ctx context.Context, ip string) error {
	pipe := s.rdb.Pipeline()
	pipe.Del(ctx, keyBanPrefix+ip)
	pipe.SRem(ctx, keyBanSet, ip)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *Store) IsBanned(ctx context.Context, ip string) (bool, *BanEntry, error) {
	raw, err := s.rdb.Get(ctx, keyBanPrefix+ip).Bytes()
	if err == redis.Nil {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	var e BanEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		return true, nil, nil
	}
	return true, &e, nil
}

func (s *Store) ListBans(ctx context.Context) ([]BanEntry, error) {
	ips, err := s.rdb.SMembers(ctx, keyBanSet).Result()
	if err != nil {
		return nil, err
	}
	out := make([]BanEntry, 0, len(ips))
	for _, ip := range ips {
		raw, err := s.rdb.Get(ctx, keyBanPrefix+ip).Bytes()
		if err == redis.Nil {
			s.rdb.SRem(ctx, keyBanSet, ip)
			continue
		}
		if err != nil {
			continue
		}
		var e BanEntry
		if json.Unmarshal(raw, &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Store) Allow(ctx context.Context, ip, note string) error {
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, keyAllowPrefix+ip, note, 0)
	pipe.SAdd(ctx, keyAllowSet, ip)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *Store) Unallow(ctx context.Context, ip string) error {
	pipe := s.rdb.Pipeline()
	pipe.Del(ctx, keyAllowPrefix+ip)
	pipe.SRem(ctx, keyAllowSet, ip)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *Store) IsAllowed(ctx context.Context, ip string) (bool, error) {
	n, err := s.rdb.Exists(ctx, keyAllowPrefix+ip).Result()
	return n > 0, err
}

func (s *Store) ListAllowed(ctx context.Context) ([]string, error) {
	return s.rdb.SMembers(ctx, keyAllowSet).Result()
}

func (s *Store) IncrFailure(ctx context.Context, ip, scope string, window time.Duration) (int64, error) {
	key := fmt.Sprintf("%s%s:%s", keyFailPrefix, scope, ip)
	pipe := s.rdb.Pipeline()
	inc := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	return inc.Val(), nil
}

func (s *Store) ResetFailure(ctx context.Context, ip, scope string) error {
	return s.rdb.Del(ctx, fmt.Sprintf("%s%s:%s", keyFailPrefix, scope, ip)).Err()
}

func (s *Store) LogEvent(ctx context.Context, ev Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: keyEvents,
		MaxLen: 10000,
		Approx: true,
		Values: map[string]any{"data": data},
	}).Err()
}

func (s *Store) ReadEvents(ctx context.Context, lastID string, count int64, block time.Duration) ([]redis.XMessage, error) {
	if lastID == "" {
		lastID = "0"
	}
	res, err := s.rdb.XRead(ctx, &redis.XReadArgs{
		Streams: []string{keyEvents, lastID},
		Count:   count,
		Block:   block,
	}).Result()
	if err != nil {
		return nil, err
	}
	if len(res) == 0 {
		return nil, nil
	}
	return res[0].Messages, nil
}

func (s *Store) TailEvents(ctx context.Context, count int64) ([]redis.XMessage, error) {
	return s.rdb.XRevRangeN(ctx, keyEvents, "+", "-", count).Result()
}

type CustomRule struct {
	ID       string `json:"id"`
	Type     string `json:"type"` // ip_cidr, path_regex, header, ua_regex
	Value    string `json:"value"`
	Action   string `json:"action"` // block, allow, ratelimit
	Note     string `json:"note,omitempty"`
	Enabled  bool   `json:"enabled"`
}

func (s *Store) UpsertRule(ctx context.Context, r CustomRule) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.rdb.HSet(ctx, keyCustomRules, r.ID, data).Err()
}

func (s *Store) DeleteRule(ctx context.Context, id string) error {
	return s.rdb.HDel(ctx, keyCustomRules, id).Err()
}

func (s *Store) ListRules(ctx context.Context) ([]CustomRule, error) {
	m, err := s.rdb.HGetAll(ctx, keyCustomRules).Result()
	if err != nil {
		return nil, err
	}
	out := make([]CustomRule, 0, len(m))
	for _, v := range m {
		var r CustomRule
		if json.Unmarshal([]byte(v), &r) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Store) RateLimitKey(ip string) string { return keyRLPrefix + ip }
