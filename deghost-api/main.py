import os
import sys
import logging
import traceback
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse, HTMLResponse, JSONResponse
import uvicorn

from routers import auth_router, sessions, alerts, reports, websocket_router
from routers.web import router as web_router
from routers.calendar import router as calendar_router
from database import init_db

# ── Sentry Error Tracking ──
import sentry_sdk
_sentry_dsn = os.environ.get("SENTRY_DSN", "")
if _sentry_dsn:
    sentry_sdk.init(
        dsn=_sentry_dsn,
        traces_sample_rate=0.1,  # 10% of transactions for performance monitoring
        environment=os.environ.get("ENVIRONMENT", "development"),
    )

# ── Logging Setup ──
_log_level = os.environ.get("LOG_LEVEL", "DEBUG" if os.environ.get("DEBUG") else "INFO").upper()
_handlers = [logging.StreamHandler(sys.stdout)]

# Only add file handler in non-container environments
if os.environ.get("LOG_TO_FILE", "true").lower() in ("true", "1", "yes"):
    from logging.handlers import RotatingFileHandler
    _handlers.append(RotatingFileHandler(
        "deghost.log", maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
    ))

logging.basicConfig(
    level=getattr(logging, _log_level, logging.INFO),
    format="%(asctime)s | %(levelname)-8s | %(name)-20s | %(message)s",
    datefmt="%H:%M:%S",
    handlers=_handlers,
)
logger = logging.getLogger("deghost")
logger.info("=" * 60)
logger.info("DeGhost API starting up")
logger.info(f"Log level: {_log_level}")
logger.info("=" * 60)

# Quiet noisy libraries
logging.getLogger("watchfiles").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logging.getLogger("urllib3").setLevel(logging.WARNING)


app = FastAPI(title="DeGhost API", version="1.0.0")

# ── CORS — configurable via CORS_ORIGINS env var ──
_cors_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=not ("*" in _cors_origins),  # Only allow credentials with specific origins
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Proxy Headers (Render / HTTPS reverse proxy support) ──
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware
app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=["*"])


# ── Rate Limiting ──
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

limiter = Limiter(key_func=get_remote_address, default_limits=["200/minute"])
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ── Error-Catching Middleware ──
@app.middleware("http")
async def catch_errors_middleware(request: Request, call_next):
    try:
        response = await call_next(request)
        # Log non-200 responses
        if response.status_code >= 400 and response.status_code != 404:
            logger.warning(f"HTTP {response.status_code} │ {request.method} {request.url.path}")
        return response
    except Exception as e:
        tb = traceback.format_exc()
        logger.error(f"💥 UNHANDLED ERROR │ {request.method} {request.url.path}")
        logger.error(f"   Exception: {type(e).__name__}: {e}")
        logger.error(f"   Traceback:\n{tb}")

        # If client expects JSON or this is an API/Auth request, return JSON
        accept = request.headers.get("accept", "")
        if request.url.path.startswith(("/api", "/auth")) or "application/json" in accept:
            return JSONResponse(
                status_code=500,
                content={"error": type(e).__name__, "detail": str(e), "path": request.url.path}
            )

        # For browser UI requests, show descriptive error box
        detail = f"{type(e).__name__}: {e}\n\n{tb}"
        return HTMLResponse(
            content=f"""<!DOCTYPE html>
<html><head><title>Error — DeGhost</title>
<style>
body {{ font-family: 'Inter', sans-serif; background: #0B1224; color: #F0F4FF; padding: 40px; }}
.error-box {{ max-width: 800px; margin: 0 auto; background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.2); border-radius: 12px; padding: 32px; }}
h1 {{ color: #EF4444; font-size: 1.5rem; margin-bottom: 8px; }}
pre {{ background: #111D38; color: #F0F4FF; padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 0.75rem; line-height: 1.6; white-space: pre-wrap; }}
a {{ color: #6366F1; }}
</style></head>
<body>
<div class="error-box">
<h1>⚠ Something went wrong</h1>
<pre>{detail}</pre>
<p style="margin-top:16px"><a href="/web/overview">← Back to Overview</a></p>
</div>
</body></html>""",
            status_code=500
        )


# Mount static files
static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")


# ── Global 422 Error Logger ──
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request, exc):
    import logging
    logger = logging.getLogger("deghost.validation")
    body = None
    try:
        body = await request.body()
        body = body.decode('utf-8', errors='replace')[:500]
    except:
        pass
    logger.error(f"422 VALIDATION ERROR on {request.method} {request.url.path}")
    logger.error(f"  Body (first 500 chars): {body}")
    logger.error(f"  Errors: {exc.errors()}")
    return JSONResponse(
        status_code=422,
        content={"detail": exc.errors(), "body_preview": body[:200] if body else None}
    )



# API routers
app.include_router(auth_router.router, prefix="/auth", tags=["Authentication"])
app.include_router(sessions.router, prefix="/api/v1", tags=["Sessions"])
app.include_router(alerts.router, prefix="/api/v1", tags=["Scanner"])
app.include_router(reports.router, prefix="/api/v1", tags=["Reports"])
app.include_router(websocket_router.router, tags=["WebSocket"])

# Web dashboard router
app.include_router(web_router, tags=["Web Dashboard"])
app.include_router(calendar_router, tags=["Calendar Integration"])

@app.on_event("startup")
async def startup_event():
    logger.info("Initializing database...")
    await init_db()
    logger.info("[OK] Database ready")

@app.get("/")
async def root():
    return RedirectResponse("/web/overview")

@app.get("/health")
async def health():
    """Deep health check — verifies database connectivity."""
    try:
        from database import async_session_maker
        from sqlalchemy import text
        async with async_session_maker() as db:
            await db.execute(text("SELECT 1"))
        return {"status": "healthy", "database": "connected"}
    except Exception as e:
        return JSONResponse(
            status_code=503,
            content={"status": "unhealthy", "database": "unreachable", "error": str(e)}
        )

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 9090))
    logger.info(f"Starting on http://0.0.0.0:{port}")
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True, log_level="info")
