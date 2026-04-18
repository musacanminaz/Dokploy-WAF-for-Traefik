package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/dokploy/waf/internal/metrics"
	"github.com/dokploy/waf/internal/store"
)

type Server struct {
	st    *store.Store
	token string
}

func New(st *store.Store, token string) *Server {
	return &Server{st: st, token: token}
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(middleware.RequestID)
	// No Compress middleware: it would buffer SSE responses from /events/stream.

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	r.Handle("/metrics", promhttp.Handler())

	r.Route("/api", func(r chi.Router) {
		r.Use(s.auth)

		r.Get("/bans", s.listBans)
		r.Post("/bans", s.createBan)
		r.Delete("/bans/{ip}", s.deleteBan)

		r.Get("/allowlist", s.listAllow)
		r.Post("/allowlist", s.createAllow)
		r.Delete("/allowlist/{ip}", s.deleteAllow)

		r.Get("/rules", s.listRules)
		r.Post("/rules", s.upsertRule)
		r.Delete("/rules/{id}", s.deleteRule)

		r.Get("/events", s.tailEvents)
		r.Get("/events/stream", s.streamEvents)
	})

	return r
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token == "" {
			next.ServeHTTP(w, r)
			return
		}
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") || strings.TrimPrefix(h, "Bearer ") != s.token {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ----- bans -----

type createBanReq struct {
	IP       string `json:"ip"`
	Reason   string `json:"reason"`
	Duration string `json:"duration"` // e.g. "15m", "1h", "0" = permanent
}

func (s *Server) listBans(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.ListBans(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) createBan(w http.ResponseWriter, r *http.Request) {
	var in createBanReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json")
		return
	}
	if net.ParseIP(in.IP) == nil {
		writeErr(w, 400, "invalid ip")
		return
	}
	var ttl time.Duration
	if in.Duration != "" && in.Duration != "0" {
		d, err := time.ParseDuration(in.Duration)
		if err != nil {
			writeErr(w, 400, "invalid duration")
			return
		}
		ttl = d
	}
	e := store.BanEntry{
		IP: in.IP, Reason: in.Reason, Source: "manual",
		CreatedAt: time.Now(),
	}
	if ttl > 0 {
		e.ExpiresAt = time.Now().Add(ttl)
	}
	if err := s.st.Ban(r.Context(), e, ttl); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	metrics.BansTotal.Inc()
	writeJSON(w, 201, e)
}

func (s *Server) deleteBan(w http.ResponseWriter, r *http.Request) {
	ip := chi.URLParam(r, "ip")
	if err := s.st.Unban(r.Context(), ip); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.WriteHeader(204)
}

// ----- allowlist -----

type allowReq struct {
	IP   string `json:"ip"`
	Note string `json:"note"`
}

func (s *Server) listAllow(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.ListAllowed(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) createAllow(w http.ResponseWriter, r *http.Request) {
	var in allowReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json")
		return
	}
	if net.ParseIP(in.IP) == nil {
		writeErr(w, 400, "invalid ip")
		return
	}
	if err := s.st.Allow(r.Context(), in.IP, in.Note); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, in)
}

func (s *Server) deleteAllow(w http.ResponseWriter, r *http.Request) {
	ip := chi.URLParam(r, "ip")
	if err := s.st.Unallow(r.Context(), ip); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.WriteHeader(204)
}

// ----- rules -----

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.ListRules(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) upsertRule(w http.ResponseWriter, r *http.Request) {
	var in store.CustomRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json")
		return
	}
	if err := validateRule(in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.st.UpsertRule(r.Context(), in); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, in)
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.st.DeleteRule(r.Context(), id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.WriteHeader(204)
}

func validateRule(r store.CustomRule) error {
	if r.ID == "" {
		return errors.New("id required")
	}
	switch r.Type {
	case "ip_cidr", "path_prefix", "path_regex", "ua_regex", "header_regex":
	default:
		return errors.New("invalid rule type")
	}
	switch r.Action {
	case "allow", "block", "ratelimit":
	default:
		return errors.New("invalid action")
	}
	if r.Value == "" {
		return errors.New("value required")
	}
	return nil
}

// ----- events -----

func (s *Server) tailEvents(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
	if n <= 0 {
		n = 100
	}
	msgs, err := s.st.TailEvents(r.Context(), n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]json.RawMessage, 0, len(msgs))
	for _, m := range msgs {
		if v, ok := m.Values["data"].(string); ok {
			out = append(out, json.RawMessage(v))
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	lastID := "$"
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		msgs, err := s.st.ReadEvents(ctx, lastID, 50, 15*time.Second)
		if err != nil {
			return
		}
		for _, m := range msgs {
			lastID = m.ID
			if v, ok := m.Values["data"].(string); ok {
				fmt.Fprintf(w, "id: %s\ndata: %s\n\n", m.ID, v)
			}
		}
		flusher.Flush()
	}
}

// ----- helpers -----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
