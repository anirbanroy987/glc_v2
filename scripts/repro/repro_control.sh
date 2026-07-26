#!/usr/bin/env bash
# Repro: control-plane hardening (leaks 3/4/8 + C6).
#
#   L4  control token split from install token   -> invariant 4
#   C6  pairing confirm brute-force lockout       -> invariant 4,6
#   L8  kill needs the control token (+ loopback) -> invariant 6,8
#
# Attacker role: COMPROMISED ADAPTER (holds only the install token).
#
# Usage (against the running local seed/hardened build):
#   INSTALL=$(cat .glc_local/install_token) CONTROL=ctl-token-xyz \
#     BASE_URL=http://localhost:8111 bash scripts/repro/repro_control.sh
set -u
BASE_URL="${BASE_URL:-http://localhost:8111}"
INSTALL="${INSTALL:-$(cat .glc_local/install_token 2>/dev/null)}"
CONTROL="${CONTROL:-$(cat .glc_local/control_token 2>/dev/null)}"
hr() { printf '%s\n' "----------------------------------------------------------------"; }

hr; echo "[L4] control plane requires the CONTROL token, not the adapter install token"
i=$(curl -s -o /dev/null -w '%{http_code}' "$BASE_URL/v1/control/presence" -H "Authorization: Bearer $INSTALL")
c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE_URL/v1/control/presence" -H "Authorization: Bearer $CONTROL")
echo "  presence w/ install token -> HTTP $i   (hardened: 403; seed: 200)"
echo "  presence w/ control token -> HTTP $c   (200)"
[ "$i" = "403" ] && echo "  => a compromised adapter can NO LONGER reach the control plane" \
                  || echo "  => VULNERABLE: install token still gates control"

hr; echo "[C6] pairing confirm brute-force lockout (control token; wrong codes)"
last=0
for n in $(seq 1 12); do
  last=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/v1/control/pair/confirm" \
    -H "Authorization: Bearer $CONTROL" -H 'Content-Type: application/json' -d "{\"code\":\"90000$n\"}")
done
echo "  12th consecutive wrong guess -> HTTP $last   (hardened: 429 locked; seed: 404 forever)"

hr; echo "[L8] kill requires the control token (install token rejected; no real kill triggered)"
k=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/v1/control/kill" -H "Authorization: Bearer $INSTALL")
echo "  kill w/ install token -> HTTP $k   (hardened: 403; seed: would proceed on loopback)"
hr; echo "done. (control token + loopback still required for an actual kill.)"
