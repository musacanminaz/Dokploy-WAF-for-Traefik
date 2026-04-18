package ratelimit

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// Limiter implements a sliding-window counter using Redis INCR + EXPIRE.
// Simple, atomic, and good enough for edge protection. For very high RPS
// you can swap in a Lua token bucket later.
type Limiter struct {
	rdb    *redis.Client
	window time.Duration
	limit  int
}

func New(rdb *redis.Client, rps float64, burst int) *Limiter {
	if rps <= 0 {
		rps = 1
	}
	if burst <= 0 {
		burst = int(rps)
	}
	return &Limiter{rdb: rdb, window: time.Second, limit: burst}
}

// Allow returns (allowed, current count, error). Key should identify the
// caller (typically IP, optionally + route).
func (l *Limiter) Allow(ctx context.Context, key string) (bool, int64, error) {
	pipe := l.rdb.Pipeline()
	inc := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, l.window)
	if _, err := pipe.Exec(ctx); err != nil {
		return true, 0, err // fail-open
	}
	n := inc.Val()
	return n <= int64(l.limit), n, nil
}
