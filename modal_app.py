"""
Modal deployment wrapper for the hardened glc gateway (Session 12).

Beyond "wrap the app", this closes the deployment-layer findings that
application code cannot:

  * A5  reproducible image   -> dependencies are installed from the FROZEN
                                uv.lock closure (no floating '>=' ranges); the
                                base is a pinned Debian Bookworm + Python 3.11.
  * A6  audit single-writer  -> the gateway runs as a SINGLE container
                                (max_containers=1) so concurrent SQLite writers
                                can't split/corrupt the hash-chained audit log;
                                the Volume persists it across restarts.
  * secrets, never in git    -> provider keys AND the gateway auth tokens
                                (GLC_API_TOKEN / GLC_CONTROL_TOKEN) arrive from
                                Modal Secrets at runtime. None are committed. The
                                app fails closed (503) if GLC_API_TOKEN is unset,
                                so the gateway is never exposed without auth.

Still deployment-layer (documented in FINDINGS.md, not closed by one wrapper):
leak 1 (one scoped Secret per adapter) and leaks 5/7 (per-adapter process +
egress isolation) need the runtime to dispatch each adapter to its own
Modal Sandbox — a routing change, not a deploy flag.

DEPLOY
------
  # provider keys (mock for class use) — the point is proving keys can be stolen
  uv run modal secret create glc-llm-keys \
      GEMINI_API_KEY=mock-not-real OPENAI_API_KEY=mock-not-real \
      GROQ_API_KEY=mock-not-real NVIDIA_API_KEY=mock-not-real

  # gateway auth tokens (random; NEVER commit these)
  uv run modal secret create glc-gateway-auth \
      GLC_API_TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(32))") \
      GLC_CONTROL_TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(32))")

  uv run modal deploy modal_app.py
  curl <url>/healthz            # {"ok": true, ...}
"""

from pathlib import Path

import modal

app = modal.App("glc-v1-gateway")

HERE = Path(__file__).parent
LOCAL_GLC = HERE / "glc"

# A5: build the image from the frozen lockfile. `uv export --frozen` resolves the
# EXACT pinned closure recorded in uv.lock (no '>=' drift between builds); we then
# install that closure with uv. The glc package itself is mounted separately (it
# is not a pip dependency), so it is excluded from the export.
image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install("uv")
    .add_local_file(HERE / "pyproject.toml", "/app/pyproject.toml", copy=True)
    .add_local_file(HERE / "uv.lock", "/app/uv.lock", copy=True)
    .run_commands(
        "cd /app && uv export --frozen --no-dev --no-emit-project --no-hashes "
        "-o /app/requirements.txt",
        "uv pip install --system -r /app/requirements.txt",
    )
    .env({"GLC_CONFIG_DIR": "/data/glc"})
    .add_local_dir(str(LOCAL_GLC), remote_path="/root/glc")
)

# Persistent Volume — the hash-chained audit db, pairing db, and tokens live here
# and survive restarts/redeploys.
data_volume = modal.Volume.from_name("glc-data", create_if_missing=True)

# Provider keys (mock) and the gateway auth tokens, injected as env at runtime.
llm_secret = modal.Secret.from_name("glc-llm-keys")
auth_secret = modal.Secret.from_name("glc-gateway-auth")  # GLC_API_TOKEN / GLC_CONTROL_TOKEN


@app.function(
    image=image,
    volumes={"/data": data_volume},
    secrets=[llm_secret, auth_secret],
    min_containers=0,  # scale to zero when idle -> protects the free tier
    max_containers=1,  # A6: one writer -> the hash-chained audit log can't split
)
@modal.asgi_app()
def fastapi_app():
    """Serve the hardened glc FastAPI app."""
    import os

    os.makedirs("/data/glc", exist_ok=True)

    from glc.main import app as web
    return web
