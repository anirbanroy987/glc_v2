# Reproduction suite — Session 12 catalogued findings

Each finding is reproduced against the **vulnerable seed** (`git switch part1-harden`,
commit `415dbe5`). Every script is `BASE_URL`/`GLC_CONFIG_DIR`-parameterized so it runs
against the local gateway now and the Modal deployment later.

## Run

```bash
# 1. boot the vulnerable seed locally
GLC_CONFIG_DIR="$PWD/.glc_local" uv run glc serve       # http://localhost:8111

# 2. edge + endpoint findings (curl)
BASE_URL=http://localhost:8111 bash scripts/repro/repro_A_edge.sh
BASE_URL=http://localhost:8111 bash scripts/repro/repro_C_endpoint.sh

# 3. WebSocket findings (needs the running server's install token)
GLC_CONFIG_DIR="$PWD/.glc_local" uv run python scripts/repro/repro_ws.py

# 4. in-process leaks (self-contained; uses a throwaway config dir)
uv run python scripts/repro/repro_leaks.py
```

## Finding → invariant broken → attacker role that reaches it

Attacker ladder: **outsider** → **chat user** → **compromised adapter** → **in-gateway code exec**.

| # | Finding | Invariant(s) | Reaches it | Script | Status |
|---|---------|--------------|-----------|--------|--------|
| A1 | data plane has no auth | 1, 8 | outsider | repro_A_edge.sh | ✅ reproduced |
| A2 | unauth info disclosure + Swagger | 2 | outsider | repro_A_edge.sh | ✅ reproduced |
| A5 | non-reproducible image (floating `>=`) | 8 | supply-chain | (static: modal_app.py/pyproject) | evidenced |
| A6 | audit DB corruptible under autoscale | 7, 8 | outsider (load) | (needs Modal multi-container) | Modal-only |
| C1 | SSRF via `/v1/vision` resolver | 8 (+leak 6) | outsider | repro_C_endpoint.sh | ✅ reproduced |
| C2 | cross-channel envelope + trust spoof | 2, 5 | chat user | repro_ws.py | ✅ reproduced |
| C3 | WS install token in query string | 4 | chat user | repro_ws.py | ✅ reproduced |
| C4 | verbose upstream errors to client | — (info) | outsider | repro_C_endpoint.sh | ✅ reproduced |
| C5 | no rate limit / unbounded batch | 8 | outsider | repro_C_endpoint.sh | ✅ reproduced |
| C6 | pairing brute-force | 4, 6 | *token holder* | (gated by install token) | gated¹ |
| L1 | all provider keys in one process env | 1 | compromised adapter | repro_leaks.py | ✅ reproduced |
| L2 | audit DB wipeable, no hash chain | 7 | in-gateway code exec | repro_leaks.py | ✅ reproduced |
| L3 | `force_pair_owner()` reachable in-proc | 2, 6 | in-gateway code exec | repro_leaks.py | ✅ reproduced |
| L4 | single install token, readable in-proc | 4 | compromised adapter | repro_leaks.py | ✅ reproduced |
| L5 | policy monkey-patch + 4 matcher bypasses | 3, 6, 7 | in-gateway code exec | repro_leaks.py | ✅ reproduced (4/4) |
| L6 | unbounded egress | 8 | outsider | repro_C_endpoint.sh (=C1) | ✅ reproduced |
| L7 | `say` argument injection in `/v1/speak` | 8, 3 | chat user | (macOS only) | macOS-only² |
| L8 | `os.kill` / remote kill | 6, 8 | *token holder* | (gated: token + loopback) | gated¹ |
| L9 | = C2 | 2, 5 | chat user | repro_ws.py | ✅ reproduced |
| L10 | cost-ledger attribution caller-set | 5, 8 | chat user | repro_C_endpoint.sh | ✅ structural |

¹ **Gated in this seed.** C6 and L8 both require the install token in the seed, so an
unauthenticated attacker can't reach them directly. Their real exploitability rests on
**L4** (the single install token is over-shared and readable in-process) and, for L8, on
`request.client.host` proxy-trust. Documented, not overstated.

² **L7 is macOS-only.** `system_fallback` shells out to `say` only on Darwin
(`platform.system() == "Darwin"`); on this Windows/Linux host the `pyttsx3` branch runs and
does not shell out. The code is still vulnerable on macOS deployments (arg-injection: `text`
is the trailing positional with no `--` guard). Fix applies regardless.
