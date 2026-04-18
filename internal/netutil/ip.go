package netutil

import (
	"net"
	"net/http"
	"strings"
)

// ClientIP extracts the real client IP from the request. When trustProxy is
// true, X-Forwarded-For (leftmost) and X-Real-IP are honored. Falls back to
// RemoteAddr. The result is always a canonical IP string (no port).
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			ip := strings.TrimSpace(parts[0])
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			if net.ParseIP(xri) != nil {
				return xri
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// CIDRContains returns true if any CIDR in list matches ip.
func CIDRContains(list []string, ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, c := range list {
		if !strings.Contains(c, "/") {
			if c == ip {
				return true
			}
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			continue
		}
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}
