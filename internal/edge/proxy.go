package edge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog/log"

	"github.com/dokploy/waf/internal/config"
	"github.com/dokploy/waf/internal/geo"
	"github.com/dokploy/waf/internal/metrics"
	"github.com/dokploy/waf/internal/netutil"
	"github.com/dokploy/waf/internal/ratelimit"
	"github.com/dokploy/waf/internal/rules"
	"github.com/dokploy/waf/internal/store"
	wafengine "github.com/dokploy/waf/internal/waf"
)

type Server struct {
	cfg      config.EdgeConfig
	coraza   *wafengine.Engine
	store    *store.Store
	rl       *ratelimit.Limiter
	geo      *geo.Resolver
	rules    *rules.Evaluator
	proxy    *httputil.ReverseProxy
	rlCfg    config.RateLimitConfig
	geoCfg   config.GeoIPConfig
}

type Deps struct {
	Cfg    config.EdgeConfig
	RLCfg  config.RateLimitConfig
	GeoCfg config.GeoIPConfig
	Coraza *wafengine.Engine
	Store  *store.Store
	RL     *ratelimit.Limiter
	Geo    *geo.Resolver
	Rules  *rules.Evaluator
}

func New(d Deps) (*Server, error) {
	up, err := url.Parse(d.Cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("parse upstream: %w", err)
	}
	proxy := httputil.NewSingleHostReverseProxy(up)
	defaultDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		defaultDirector(req)
		req.Host = req.Header.Get("X-Forwarded-Host")
		if req.Host == "" {
			req.Host = req.URL.Host
		}
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, e error) {
		log.Warn().Err(e).Str("path", r.URL.Path).Msg("upstream error")
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}
	return &Server{
		cfg:    d.Cfg,
		rlCfg:  d.RLCfg,
		geoCfg: d.GeoCfg,
		coraza: d.Coraza,
		store:  d.Store,
		rl:     d.RL,
		geo:    d.Geo,
		rules:  d.Rules,
		proxy:  proxy,
	}, nil
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := netutil.ClientIP(r, s.cfg.TrustProxyHeaders)
	reqID := newReqID()
	r.Header.Set("X-Request-ID", reqID)
	w.Header().Set("X-Request-ID", reqID)

	ev := store.Event{
		Time: time.Now(),
		IP:   ip, Method: r.Method, Host: r.Host, Path: r.URL.Path,
		Meta: map[string]string{"req_id": reqID},
	}

	// 1. Allowlist — bypass all checks
	if s.store != nil {
		if ok, _ := s.store.IsAllowed(ctx, ip); ok {
			s.forward(w, r, &ev, "allow_listed")
			return
		}
	}

	// 2. Ban list
	if s.store != nil {
		if banned, entry, _ := s.store.IsBanned(ctx, ip); banned {
			reason := "ip_banned"
			if entry != nil {
				reason = "ip_banned:" + entry.Reason
			}
			s.deny(w, &ev, http.StatusForbidden, "ban", reason, 0)
			return
		}
	}

	// 3. Geo
	if s.geo != nil {
		country := s.geo.Country(ip)
		ev.Country = country
		if !s.geo.Allowed(country) {
			s.deny(w, &ev, http.StatusForbidden, "geo", "country_blocked:"+country, 0)
			return
		}
	}

	// 4. Custom rules
	if s.rules != nil {
		d := s.rules.Evaluate(ip, r.URL.Path, r.UserAgent(), flattenHeaders(r.Header))
		switch d.Action {
		case "block":
			s.deny(w, &ev, http.StatusForbidden, "rule:"+d.RuleID, d.Note, 0)
			return
		case "allow":
			s.forward(w, r, &ev, "rule_allow:"+d.RuleID)
			return
		}
	}

	// 5. Rate limit
	if s.rl != nil {
		ok, count, _ := s.rl.Allow(ctx, s.store.RateLimitKey(ip))
		if !ok {
			viol, _ := s.store.IncrFailure(ctx, ip, "rl", 10*time.Minute)
			if s.rlCfg.BanAfter > 0 && int(viol) >= s.rlCfg.BanAfter {
				_ = s.store.Ban(ctx, store.BanEntry{
					IP:        ip,
					Reason:    "rate_limit_exceeded",
					Source:    "auto",
					CreatedAt: time.Now(),
					ExpiresAt: time.Now().Add(s.rlCfg.BanDuration),
				}, s.rlCfg.BanDuration)
				metrics.BansTotal.Inc()
			}
			w.Header().Set("Retry-After", "60")
			ev.Meta["rl_count"] = strconv.FormatInt(count, 10)
			s.deny(w, &ev, http.StatusTooManyRequests, "ratelimit", "rps_exceeded", 0)
			return
		}
	}

	// 6. Coraza (OWASP CRS)
	if s.coraza != nil {
		if v, body, ok := s.runCoraza(ctx, r, ip, reqID); !ok {
			if s.cfg.BlockMode {
				s.deny(w, &ev, v.Status, "coraza", v.Log, v.RuleID)
				return
			}
			log.Warn().Int("rule", v.RuleID).Str("ip", ip).Msg("coraza detect-only match")
			metrics.RuleHits.WithLabelValues("coraza", strconv.Itoa(v.RuleID)).Inc()
			r.Body = io.NopCloser(bytes.NewReader(body))
		} else if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
	}

	s.forward(w, r, &ev, "forwarded")
}

func (s *Server) runCoraza(ctx context.Context, r *http.Request, ip, reqID string) (wafengine.Verdict, []byte, bool) {
	tx := s.coraza.NewTransactionWithID(reqID)
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	host := r.Host
	port := 80
	if h, p, err := splitHostPort(r.Host); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	tx.ProcessConnection(ip, 0, host, port)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return wafengine.VerdictFrom(it), nil, false
	}

	var body []byte
	if r.Body != nil && r.ContentLength != 0 {
		limit := s.cfg.BodyLimitBytes
		if limit <= 0 {
			limit = 10 << 20
		}
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close()
		if err == nil && int64(len(body)) > limit {
			body = body[:limit]
		}
		if len(body) > 0 {
			it, _, werr := tx.WriteRequestBody(body)
			if werr != nil {
				log.Warn().Err(werr).Msg("coraza body write")
			}
			if it != nil {
				return wafengine.VerdictFrom(it), body, false
			}
		}
	}
	if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
		return wafengine.VerdictFrom(it), body, false
	}
	return wafengine.Verdict{}, body, true
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, ev *store.Event, action string) {
	start := time.Now()
	rw := &statusRecorder{ResponseWriter: w, status: 200}
	s.proxy.ServeHTTP(rw, r)
	ev.Status = rw.status
	ev.Action = action
	metrics.RequestsTotal.WithLabelValues(action).Inc()
	metrics.UpstreamLatency.WithLabelValues(strconv.Itoa(rw.status)).Observe(time.Since(start).Seconds())
	s.logEvent(r.Context(), *ev)
}

func (s *Server) deny(w http.ResponseWriter, ev *store.Event, status int, action, reason string, ruleID int) {
	ev.Status = status
	ev.Action = action
	ev.Reason = reason
	ev.RuleID = ruleID
	metrics.RequestsTotal.WithLabelValues(action).Inc()
	if ruleID > 0 {
		metrics.RuleHits.WithLabelValues("coraza", strconv.Itoa(ruleID)).Inc()
	} else {
		metrics.RuleHits.WithLabelValues(action, reason).Inc()
	}
	s.logEvent(context.Background(), *ev)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(fmt.Sprintf(`{"error":"blocked","reason":%q,"request_id":%q}`, reason, ev.Meta["req_id"])))
}

func (s *Server) logEvent(ctx context.Context, ev store.Event) {
	if s.store == nil {
		return
	}
	c, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if err := s.store.LogEvent(c, ev); err != nil && !errors.Is(err, redis.Nil) {
		log.Debug().Err(err).Msg("log event")
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func splitHostPort(hp string) (string, string, error) {
	i := strings.LastIndex(hp, ":")
	if i < 0 || strings.Contains(hp[i+1:], "]") {
		return hp, "80", nil
	}
	return hp[:i], hp[i+1:], nil
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		if len(v) > 0 {
			out[strings.ToLower(k)] = v[0]
		}
	}
	return out
}

func newReqID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
