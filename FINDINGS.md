# FINDINGS — Session 12 Part 1 (hardened glc gateway)

This branch (`part1-harden`) takes the **vulnerable seed** (`415dbe5`, "glc_v2:
Session 12 Part-2 reference target"), reproduces every catalogued finding
(Section 6 groups A/C + Section 7's ten leaks) against a running gateway, and
fixes each one. For every finding below: the **invariant** it broke (Section 4),
the **attacker role** that reaches it, the **fix** (with commit), and how it was
**re-verified** from PASS-vulnerable → FAIL-to-exploit.

**Reproduction suite:** [`scripts/repro/`](scripts/repro/README.md) — one script
per finding group, `BASE_URL`/`GLC_CONFIG_DIR`-parameterized, verified against
both the local seed and the live Modal deploy.

**Live deployment:** `https://anirbanroy987--glc-v1-gateway-fastapi-app.modal.run`
(hardened build; `/healthz` ok, `/docs` 404, data plane 401 without a token).

**Tests:** `241 passed, 9 skipped` (`uv run pytest -m "not requires_live_api"`);
`ruff check glc` clean.

The 8 invariants: (1) adapter never gets a provider credential · (2) action
authorised against real user/tenant/args · (3) tool/retrieved content never
becomes instructions · (4) a credential can't be replayed or widened · (5) memory
partitioned by tenant + provenance · (6) high-impact action needs approval bound
to final params · (7) no component edits its own audit history · (8) enforceable
limits on time/tokens/tool-calls/money.

---

## Section 6 — deployment / edge (groups A & C)

| # | Finding | Inv | Attacker | Fix (commit) | Re-verified |
|---|---------|-----|----------|--------------|-------------|
| A1 | data plane had no auth | 1,8 | outsider | Edge middleware requires `Bearer $GLC_API_TOKEN` on the data plane; **fails closed** 503 if unset (`d1a22ed`) | outsider `/v1/chat` → **401** (was 503-dispatch); token → passes |
| A2 | unauth info disclosure + Swagger | 2 | outsider | Same gate on the 7 info GETs; `/docs,/redoc,/openapi` disabled unless `GLC_ENABLE_DOCS` (`d1a22ed`) | 7/7 info → **401**; docs → **404** |
| A5 | non-reproducible image (floating `>=`) | 8 | supply-chain | Image built from **frozen `uv.lock`** (`uv export --frozen` → `uv pip install`); pinned base (`bf6025b`) | image builds from the locked closure |
| A6 | audit DB corruptible under autoscale | 7,8 | outsider (load) | `max_containers=1` (single writer) + WAL/busy_timeout + serialized append (`bf6025b`,`94da464`) | one container; chain stays linear |
| C1 | SSRF via `/v1/vision` resolver | 8 | outsider | `glc/security/ssrf.py`: block private/loopback/link-local/reserved (v4+v6), no auto-redirects (re-validated per hop), size cap (`f8fb438`) | loopback/169.254/RFC-1918 → **"image url rejected"** (live) |
| C2 | cross-channel envelope + trust spoof | 2,5 | chat user | WS rejects `env.channel != route` (close 1008, audit `channel_mismatch`); trust **derived server-side** (`6858e30`) | telegram socket claiming slack → **"does not match route"** |
| C3 | WS install token in query string | 4 | chat user | Token accepted **only** from `Authorization` header; constant-time compare (`6858e30`) | `?token=` → **403** |
| C4 | verbose upstream errors to client | — | outsider | `_upstream_error()`: generic body + correlation id; detail logged server-side (`4da2dfa`) | error → `{"error","correlation_id"}` only |
| C5 | no rate limit / unbounded batch | 8 | outsider | `calls ≤ 32`, `max_concurrency ∈ [1,8]`, audio/text byte caps (`2278932`) | 2000-call batch → **422** (live) |
| C6 | pairing brute-force | 4,6 | control-token holder | Confirm serialized + atomic + **lockout after 10 misses** → 429 (`2e59786`) | 11th wrong guess → **429** |

## Section 7 — in-process leaks

| # | Leak | Inv | Attacker | Fix (commit) | Re-verified |
|---|------|-----|----------|--------------|-------------|
| 1 | all provider keys in one process env | 1 | compromised adapter | **deployment-layer** — see residuals | (documented) |
| 2 | audit DB wipeable, no hash chain | 7 | in-gateway code exec | per-row `sha256(prev\|payload)` chain + `verify_chain()`; serialized writer (`94da464`) | direct DELETE → `verify_chain()` **"chain break before id=2"** |
| 3 | `force_pair_owner()` reachable in-proc | 2,6 | in-gateway code exec | control routes require the **operator control token**; adapter token can't mint owners (`2e59786`) | install token on control → **403** |
| 4 | single install token gates everything | 4 | compromised adapter | **control token split** from install token (`GLC_CONTROL_TOKEN`), constant-time (`2e59786`) | install→403 / control→200 on `/v1/control/*` |
| 5 | policy matcher bypasses (×4) | 3,6 | in-gateway code exec | glob `re.fullmatch(…,DOTALL)` anchored; non-str fail-closed; casefold; expanduser+normalize (`23babf7`) | `repro_leaks.py` L5 **4/4 → 0/4** bypasses |
| 6 | unbounded egress | 8 | outsider | SSRF allowlist on server-side fetch (= C1, `f8fb438`) | (same as C1, live) |
| 7 | `say` argument injection | 8,3 | chat user | text passed via `say -f <tempfile>`, never as a positional (`5c54268`) | macOS-only path; injection surface removed |
| 8 | `os.kill` / remote kill | 6,8 | control-token holder | kill requires **control token + loopback** (defense in depth) (`2e59786`) | install token → **403**; loopback gate kept |
| 9 | = C2 | 2,5 | chat user | (see C2, `6858e30`) | (same as C2) |
| 10 | cost-ledger poisoning | 5,8 | chat user | `log_call` clamps counts (non-neg, bounded, provider) + caps attribution labels (`5c54268`) | absurd counts/labels bounded |

### Policy-matcher sub-bugs (the reachable half of leak 5), all `23babf7`
- **5a newline glob** → `re.fullmatch(regex, value, re.DOTALL)`, fully anchored.
- **5b non-string type-confusion** → non-str value **matches** the protective rule (fail closed); list matches if any element does.
- **5c case-sensitive deny** (`SUDO`) → `command_matches` casefolds both sides.
- **5d absolute-path / `expanduser`** → expand `~` and normalize separators on both pattern and value.

---

## Still deployment-layer (honest scope — not closed by app code alone)

- **Leak 1 — shared-process secrets.** One process still reads all provider keys
  from env. A true wall needs the runtime to dispatch each adapter to its **own
  container with its own scoped Secret** — a routing change, not a deploy flag.
- **Leak 5 monkey-patch / Leak 7 process isolation.** The matcher fixes close the
  *reachable* deny-bypasses, but in-process code can still reassign the engine
  global. Full isolation = running the policy engine and untrusted tool bodies in
  their own **Modal Sandboxes** with an outbound-domain allowlist. `modal_app.py`
  documents the shape; wiring it needs off-process dispatch the gateway does not
  yet do.
- **Leak 8 residual.** The kill gate trusts `request.client.host`; behind a
  reverse proxy that can be the proxy IP. On Modal the real caller IP is passed
  (PR #72's "everyone looks like loopback" premise was disproven), so the gate
  holds here.
- **Leak 10 attribution.** Counts are validated, but per-tenant `agent/session`
  attribution that can't be spoofed across tenants needs per-principal tokens (S13).

These are called out rather than silently left — they are the boundary between the
S12 application-hardening layer and the environmental isolation layer.
