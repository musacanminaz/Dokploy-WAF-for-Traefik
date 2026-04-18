package geo

import (
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/oschwald/geoip2-golang"
)

type Resolver struct {
	db       *geoip2.Reader
	mu       sync.RWMutex
	blocked  map[string]struct{}
	allowed  map[string]struct{}
	hasAllow bool
}

func Open(path string, blocked, allowed []string) (*Resolver, error) {
	if path == "" {
		return nil, errors.New("geoip db path empty")
	}
	db, err := geoip2.Open(path)
	if err != nil {
		return nil, err
	}
	r := &Resolver{db: db, blocked: toSet(blocked), allowed: toSet(allowed)}
	r.hasAllow = len(r.allowed) > 0
	return r, nil
}

func (r *Resolver) Close() { _ = r.db.Close() }

// Country returns ISO country code for the ip, or "" if unknown.
func (r *Resolver) Country(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	rec, err := r.db.Country(parsed)
	if err != nil {
		return ""
	}
	return strings.ToUpper(rec.Country.IsoCode)
}

// Allowed returns false if the country is blocked (or not in allowlist
// when one is configured). Empty country = allowed (unknown).
func (r *Resolver) Allowed(country string) bool {
	if country == "" {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, bad := r.blocked[country]; bad {
		return false
	}
	if r.hasAllow {
		_, ok := r.allowed[country]
		return ok
	}
	return true
}

func toSet(xs []string) map[string]struct{} {
	m := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		m[strings.ToUpper(strings.TrimSpace(x))] = struct{}{}
	}
	return m
}
