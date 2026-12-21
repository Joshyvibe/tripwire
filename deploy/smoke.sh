#!/usr/bin/env bash
# Smoke test of the running platform, through the nginx proxy, the way a browser
# uses it. Used by CI after `docker compose ... up --wait`, and runnable locally:
#   DEMO_PASSWORD=... deploy/smoke.sh
# Needs the demo data (seed_demo). Makes no model calls, costs nothing.
set -euo pipefail

BASE="${BASE:-http://127.0.0.1:8080}"
: "${DEMO_PASSWORD:?set DEMO_PASSWORD to the password of the seeded demo users}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
status() { curl -s -o /dev/null -w '%{http_code}' -b "$JAR" -c "$JAR" "$@"; }

# 1. Health, and nothing more than ok/unavailable.
[ "$(curl -s "$BASE/api/health")" = '{"status":"ok"}' ] || fail "health"
ok "health is ok"

# 2. The UI is served, with the security headers on.
headers="$(curl -s -D - -o /dev/null "$BASE/login")"
grep -qi '^HTTP/1.1 200' <<<"$headers" || fail "login page"
grep -qi '^x-frame-options: DENY' <<<"$headers" || fail "X-Frame-Options header"
grep -qi "^content-security-policy: .*frame-ancestors 'none'" <<<"$headers" || fail "CSP header"
grep -qi '^x-content-type-options: nosniff' <<<"$headers" || fail "nosniff header"
grep -qi '^server: nginx/' <<<"$headers" && fail "nginx version is advertised"
ok "login page served with security headers"

# 3. Unauthenticated API calls are refused.
[ "$(status "$BASE/api/tenants/tenant-alpha/alerts")" = 403 ] || fail "API without login"
ok "API refuses anonymous callers"

# 4. Real login: CSRF cookie, then POST with the token and the browser's Origin.
status "$BASE/api/auth/csrf" > /dev/null
token="$(awk '$6 == "csrftoken" {print $7}' "$JAR")"
[ -n "$token" ] || fail "no CSRF cookie"
body="$(printf '{"username":"alpha-analyst","password":"%s"}' "$DEMO_PASSWORD")"
code="$(status -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' -H "Origin: $BASE" -H "X-CSRFToken: $token" --data "$body")"
[ "$code" = 200 ] || fail "login (HTTP $code)"
ok "login through the proxy (session + CSRF)"

# 5. Tenant isolation holds through the proxy.
[ "$(status "$BASE/api/tenants/tenant-alpha/alerts")" = 200 ] || fail "own tenant's alerts"
[ "$(status "$BASE/api/tenants/tenant-bravo/alerts")" = 404 ] || fail "other tenant must be 404"
ok "own tenant 200, other tenant 404"

# 6. WebSocket upgrade works on /ws/ with our Origin, and is refused from another site.
ws() {  # prints the HTTP status of a WebSocket handshake
  curl -s -o /dev/null -w '%{http_code}' --max-time 3 -b "$JAR" \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H "Origin: $1" \
    "$BASE/ws/tenants/tenant-alpha/runs/00000000-0000-0000-0000-000000000000/" || true
}
[ "$(ws "$BASE")" = 101 ] || fail "WebSocket upgrade through the proxy"
[ "$(ws "https://evil.example.com")" = 403 ] || fail "foreign Origin must be refused"
ok "WebSocket: upgrade 101 for us, 403 for a foreign Origin"

echo "smoke test passed"
