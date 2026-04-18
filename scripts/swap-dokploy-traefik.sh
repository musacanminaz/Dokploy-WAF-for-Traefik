#!/usr/bin/env bash
#
# Moves Dokploy's Traefik off host ports 80/443 so the WAF stack can take
# them. Idempotent — running twice does nothing harmful.
#
# Run on the Dokploy server (as root):
#   curl -fsSL https://raw.githubusercontent.com/<you>/dokploy-waf/main/scripts/swap-dokploy-traefik.sh | bash
# or manually:
#   sudo bash scripts/swap-dokploy-traefik.sh

set -euo pipefail

COMPOSE_FILE="${DOKPLOY_TRAEFIK_COMPOSE:-/etc/dokploy/traefik/docker-compose.yml}"

if [[ ! -f "$COMPOSE_FILE" ]]; then
	echo "error: $COMPOSE_FILE not found. Set DOKPLOY_TRAEFIK_COMPOSE if your install path differs." >&2
	exit 1
fi

BACKUP="$COMPOSE_FILE.bak.$(date +%Y%m%d-%H%M%S)"
cp "$COMPOSE_FILE" "$BACKUP"
echo "backed up to $BACKUP"

# Rewrite host port bindings: "80:80" -> "127.0.0.1:8000:80"
#                            "443:443" -> (remove, WAF handles TLS)
python3 - "$COMPOSE_FILE" <<'PY'
import re, sys, pathlib
p = pathlib.Path(sys.argv[1])
txt = p.read_text()

def replace_port(line):
    # match list entries like  - "80:80"  or  - 80:80
    m = re.match(r'(\s*-\s*)"?(\d+):(\d+)"?\s*$', line)
    if not m:
        return line
    indent, host, cont = m.group(1), m.group(2), m.group(3)
    if host == "80" and cont == "80":
        return f'{indent}"127.0.0.1:8000:80"\n'
    if host == "443" and cont == "443":
        return ""  # drop — WAF + Caddy will own 443
    return line

out = "".join(replace_port(l) for l in txt.splitlines(keepends=True))
if out != txt:
    p.write_text(out)
    print("rewrote port mappings")
else:
    print("no port changes needed (already swapped?)")
PY

echo "restarting Dokploy Traefik..."
( cd "$(dirname "$COMPOSE_FILE")" && docker compose up -d )

echo
echo "done. Dokploy Traefik is now on 127.0.0.1:8000."
echo "Verify:  curl -I http://127.0.0.1:8000"
echo "If anything is wrong, restore with:  cp $BACKUP $COMPOSE_FILE && docker compose up -d"
