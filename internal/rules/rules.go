package rules

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dokploy/waf/internal/netutil"
	"github.com/dokploy/waf/internal/store"
)

type Decision struct {
	Action string // "" (no match), "block", "allow", "ratelimit"
	RuleID string
	Note   string
}

// Evaluator holds compiled custom rules and refreshes them from Redis.
type Evaluator struct {
	st    *store.Store
	mu    sync.RWMutex
	rules []compiled
	stop  chan struct{}
}

type compiled struct {
	raw   store.CustomRule
	regex *regexp.Regexp
}

func NewEvaluator(st *store.Store) *Evaluator {
	return &Evaluator{st: st, stop: make(chan struct{})}
}

// Start begins periodic refresh of custom rules from Redis.
func (e *Evaluator) Start(ctx context.Context, interval time.Duration) {
	_ = e.refresh(ctx)
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				_ = e.refresh(ctx)
			case <-e.stop:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (e *Evaluator) Stop() { close(e.stop) }

func (e *Evaluator) refresh(ctx context.Context) error {
	list, err := e.st.ListRules(ctx)
	if err != nil {
		return err
	}
	compiled := make([]compiled, 0, len(list))
	for _, r := range list {
		if !r.Enabled {
			continue
		}
		c := newCompiled(r)
		compiled = append(compiled, c)
	}
	e.mu.Lock()
	e.rules = compiled
	e.mu.Unlock()
	return nil
}

func newCompiled(r store.CustomRule) compiled {
	c := compiled{raw: r}
	switch r.Type {
	case "path_regex", "ua_regex", "header_regex":
		if re, err := regexp.Compile(r.Value); err == nil {
			c.regex = re
		}
	}
	return c
}

// Evaluate runs all rules against the given request context and returns the
// first decisive action. "allow" short-circuits over "block".
func (e *Evaluator) Evaluate(ip, path, userAgent string, headers map[string]string) Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var blockHit *compiled
	for i, r := range e.rules {
		if !match(r, ip, path, userAgent, headers) {
			continue
		}
		switch r.raw.Action {
		case "allow":
			return Decision{Action: "allow", RuleID: r.raw.ID, Note: r.raw.Note}
		case "block":
			if blockHit == nil {
				blockHit = &e.rules[i]
			}
		case "ratelimit":
			return Decision{Action: "ratelimit", RuleID: r.raw.ID, Note: r.raw.Note}
		}
	}
	if blockHit != nil {
		return Decision{Action: "block", RuleID: blockHit.raw.ID, Note: blockHit.raw.Note}
	}
	return Decision{}
}

func match(r compiled, ip, path, ua string, headers map[string]string) bool {
	switch r.raw.Type {
	case "ip_cidr":
		return netutil.CIDRContains([]string{r.raw.Value}, ip)
	case "path_prefix":
		return strings.HasPrefix(path, r.raw.Value)
	case "path_regex":
		return r.regex != nil && r.regex.MatchString(path)
	case "ua_regex":
		return r.regex != nil && r.regex.MatchString(ua)
	case "header_regex":
		// Value format: "Header-Name:regex"
		i := strings.IndexByte(r.raw.Value, ':')
		if i < 0 || r.regex == nil {
			return false
		}
		name := r.raw.Value[:i]
		v := headers[strings.ToLower(name)]
		return r.regex.MatchString(v)
	}
	return false
}
