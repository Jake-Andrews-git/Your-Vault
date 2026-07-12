import asyncio
import contextlib
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import auth, health, vault
from app.core.config import get_settings
from app.services import compromise_alert_job
from app.web import routes as web_routes

_NO_STORE_PREFIXES = ("/web/",)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    settings.get_crypto_key()
    alert_task: asyncio.Task | None = None
    if settings.compromise_alert_email_enabled:
        alert_task = asyncio.create_task(compromise_alert_job.run_compromise_alert_loop())
        logger.info("Compromise alert email loop started")
    yield
    if alert_task is not None:
        alert_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await alert_task


app = FastAPI(title="YourVault API", lifespan=lifespan)


@app.get("/")
def read_root() -> RedirectResponse:
    return RedirectResponse(url="/web/login", status_code=307)


@app.middleware("http")
async def set_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' https://cdn.jsdelivr.net; "
        "img-src 'self' data:; "
        "font-src 'self' https://cdn.jsdelivr.net; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith(_NO_STORE_PREFIXES):
        response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(health.router, prefix="/health", tags=["health"])
app.include_router(auth.router, prefix="/auth", tags=["auth"])
app.include_router(vault.router, prefix="/vault", tags=["vault"])
app.include_router(web_routes.router)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
