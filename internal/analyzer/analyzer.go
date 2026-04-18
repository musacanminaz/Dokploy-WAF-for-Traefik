package analyzer

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/dokploy/waf/internal/config"
	"github.com/dokploy/waf/internal/metrics"
	"github.com/dokploy/waf/internal/store"
)

// Analyzer consumes events from the Redis stream and applies detection
// rules that produce automatic bans (brute-force, coraza repeat offenders,
// 4xx floods). Idempotent — keeps its own scope counters per IP.
type Analyzer struct {
	st  *store.Store
	cfg config.AnalyzerConfig
}

func New(st *store.Store, cfg config.AnalyzerConfig) *Analyzer {
	return &Analyzer{st: st, cfg: cfg}
}

func (a *Analyzer) Run(ctx context.Context) {
	lastID := "$"
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		msgs, err := a.st.ReadEvents(ctx, lastID, 100, 10*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn().Err(err).Msg("analyzer read")
			time.Sleep(time.Second)
			continue
		}
		for _, m := range msgs {
			lastID = m.ID
			raw, ok := m.Values["data"].(string)
			if !ok {
				continue
			}
			var ev store.Event
			if err := json.Unmarshal([]byte(raw), &ev); err != nil {
				continue
			}
			a.process(ctx, ev)
		}
	}
}

func (a *Analyzer) process(ctx context.Context, ev store.Event) {
	if ev.IP == "" {
		return
	}

	// 1. Brute-force on sensitive paths
	if a.isBruteForcePath(ev.Path) && (ev.Status == 401 || ev.Status == 403 || ev.Status == 429) {
		n, err := a.st.IncrFailure(ctx, ev.IP, "bf", a.cfg.BruteForceWindow)
		if err == nil && int(n) >= a.cfg.BruteForceThreshold {
			a.autoBan(ctx, ev.IP, "brute_force:"+ev.Path, a.cfg.BruteForceBanTime)
			_ = a.st.ResetFailure(ctx, ev.IP, "bf")
		}
	}

	// 2. Coraza repeat offenders — 3 CRS hits in 10 min = 30 min ban
	if ev.Action == "coraza" && ev.RuleID > 0 {
		n, err := a.st.IncrFailure(ctx, ev.IP, "crs", 10*time.Minute)
		if err == nil && n >= 3 {
			a.autoBan(ctx, ev.IP, "owasp_crs_repeat", 30*time.Minute)
			_ = a.st.ResetFailure(ctx, ev.IP, "crs")
		}
	}

	// 3. Generic 4xx flood — 50 in 5 min
	if ev.Status >= 400 && ev.Status < 500 && ev.Action == "forwarded" {
		n, err := a.st.IncrFailure(ctx, ev.IP, "4xx", 5*time.Minute)
		if err == nil && n >= 50 {
			a.autoBan(ctx, ev.IP, "4xx_flood", 15*time.Minute)
			_ = a.st.ResetFailure(ctx, ev.IP, "4xx")
		}
	}
}

func (a *Analyzer) autoBan(ctx context.Context, ip, reason string, ttl time.Duration) {
	// Never auto-ban allowlisted IPs
	if ok, _ := a.st.IsAllowed(ctx, ip); ok {
		return
	}
	e := store.BanEntry{
		IP: ip, Reason: reason, Source: "analyzer",
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(ttl),
	}
	if err := a.st.Ban(ctx, e, ttl); err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("auto ban failed")
		return
	}
	metrics.BansTotal.Inc()
	log.Info().Str("ip", ip).Str("reason", reason).Dur("ttl", ttl).Msg("auto banned")
}

func (a *Analyzer) isBruteForcePath(path string) bool {
	for _, p := range a.cfg.BruteForcePaths {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}
