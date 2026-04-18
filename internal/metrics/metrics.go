package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	RequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "waf_requests_total",
		Help: "Total requests processed by the WAF edge.",
	}, []string{"action"})

	RuleHits = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "waf_rule_hits_total",
		Help: "Rule hits grouped by rule id / source.",
	}, []string{"source", "rule"})

	UpstreamLatency = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "waf_upstream_latency_seconds",
		Help:    "Latency of upstream requests.",
		Buckets: prometheus.DefBuckets,
	}, []string{"status"})

	BansTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "waf_bans_total",
		Help: "Total IP bans created.",
	})
)
