# Dokploy WAF

Cloudflare-style, self-hosted Web Application Firewall that sits in front of
your Dokploy Traefik and protects all deployed services.

## Features

- **OWASP Core Rule Set** via [Coraza](https://github.com/corazawaf/coraza) — SQLi, XSS, RCE, LFI, protocol anomalies, scanner detection (paranoia levels 1–4).
- **IP ban / allowlist** (Redis-backed, hot-reloaded every request).
- **Rate limiting** with automatic ban after N violations.
- **GeoIP blocking** (MaxMind GeoLite2).
- **Custom rules**: CIDR, path prefix/regex, User-Agent regex, header regex — actions: `block` / `allow` / `ratelimit`.
- **Behavioral analyzer** that auto-bans brute-force (login paths), 4xx floods, and repeat CRS offenders.
- **Prometheus metrics** + **event stream** (Redis Streams, SSE endpoint).
- **Detect-only mode** for safe rollout before flipping `block_mode: true`.

## Architecture

```
  client ─► waf-edge :80 ──► Dokploy Traefik :8000 ──► your apps
                │                  ▲
                │                  │
                ▼                  │
              Redis  ◄── waf-api :9090 (management + SSE)
                ▲
                │
             analyzer (in waf-api) — reads event stream, auto-bans
```

Two Go binaries, one Redis. The edge binary is the hot path (proxy). The
API binary runs management endpoints and the analyzer.

## Quick start

1. Make sure Dokploy's Traefik is **not** binding host port 80/443.
   Change its entrypoints to, e.g., `:8000` internally.

2. Build & run:

   ```bash
   export WAF_UPSTREAM="http://host.docker.internal:8000"
   export WAF_API_TOKEN="$(openssl rand -hex 32)"
   docker compose up -d --build
   ```

3. Verify:

   ```bash
   curl -I http://localhost/
   curl -s http://localhost:9090/healthz
   curl -s -H "Authorization: Bearer $WAF_API_TOKEN" \
        http://localhost:9090/api/bans
   ```

## Management API

All endpoints under `/api` require `Authorization: Bearer <WAF_API_TOKEN>`.

| Method | Path                       | Purpose                      |
|--------|----------------------------|------------------------------|
| GET    | /api/bans                  | list current IP bans         |
| POST   | /api/bans                  | ban an IP (`{ip, reason, duration}`) |
| DELETE | /api/bans/{ip}             | lift a ban                   |
| GET    | /api/allowlist             | list allowlisted IPs         |
| POST   | /api/allowlist             | add to allowlist             |
| DELETE | /api/allowlist/{ip}        | remove from allowlist        |
| GET    | /api/rules                 | list custom rules            |
| POST   | /api/rules                 | upsert a custom rule         |
| DELETE | /api/rules/{id}            | delete a custom rule         |
| GET    | /api/events?n=100          | tail recent events           |
| GET    | /api/events/stream         | SSE live event stream        |

Ban an IP for 1 hour:
```bash
curl -X POST http://localhost:9090/api/bans \
     -H "Authorization: Bearer $WAF_API_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"ip":"1.2.3.4","reason":"manual","duration":"1h"}'
```

Add a custom rule (block requests containing `sqlmap` in UA):
```bash
curl -X POST http://localhost:9090/api/rules \
     -H "Authorization: Bearer $WAF_API_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"id":"ua-sqlmap","type":"ua_regex","value":"(?i)sqlmap","action":"block","enabled":true}'
```

## GeoIP

1. Download a `GeoLite2-Country.mmdb` from MaxMind (free account).
2. Mount it in `docker-compose.yml` and set:

   ```yaml
   geoip:
     enabled: true
     db_path: /var/lib/GeoLite2-Country.mmdb
     blocked_countries: ["RU","KP","IR"]
   ```

## Safe rollout

Start in **detect-only** mode — WAF sees every request, logs rule hits, but
forwards everything. Watch `/api/events?n=500` and `/metrics` for false
positives, then flip `block_mode: true`.

```yaml
edge:
  block_mode: false   # flip to true when ready
```

## Tuning paranoia

Higher paranoia = more rules enabled, more false positives.

| Level | When to use                                           |
|-------|-------------------------------------------------------|
| 1     | Default. Public sites with mixed traffic.             |
| 2     | APIs you control the clients of.                      |
| 3     | High-value assets with narrow traffic patterns.       |
| 4     | Paranoid. Expect to write many exclusions.            |

## Metrics

Prometheus scrape targets:
- `http://waf-edge:8080/metrics`
- `http://waf-api:9090/metrics`

Key series: `waf_requests_total{action}`, `waf_rule_hits_total{source,rule}`,
`waf_bans_total`, `waf_upstream_latency_seconds`.
