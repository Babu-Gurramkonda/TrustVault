"""TrustVault FastAPI application entrypoint.

Serves:
- /api/*  -> FastAPI REST endpoints
- /       -> Built React SPA (when FRONTEND_DIST_DIR or ../frontend/dist exists)
- /docs   -> Enabled only outside production
"""
from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.api.routes import audit, auth, documents, profile, shares
from app.core.config import Settings, get_settings
from app.core.database import find_database_role_problems, get_engine, verify_database_role


@asynccontextmanager
async def lifespan(_app: FastAPI):
    engine = get_engine()
    verify_database_role(engine)
    yield


def _resolve_frontend_dist(settings: Settings) -> Path | None:
    if settings.frontend_dist_dir:
        candidate = Path(settings.frontend_dist_dir).resolve()
        if (candidate / "index.html").is_file():
            return candidate
    default_candidate = (Path(__file__).resolve().parents[2] / "frontend" / "dist").resolve()
    if (default_candidate / "index.html").is_file():
        return default_candidate
    return None


def create_app() -> FastAPI:
    settings = get_settings()
    is_prod = settings.environment == "production"

    app = FastAPI(
        title="TrustVault API",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
    )

    if settings.cors_allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )

    @app.middleware("http")
    async def request_context_and_security_headers(request: Request, call_next) -> Response:
        request.state.request_id = uuid.uuid4()
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if is_prod:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        if is_prod or request.url.path not in ("/docs", "/redoc"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
                "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            )
        response.headers["X-Request-ID"] = str(request.state.request_id)
        return response

    @app.get("/api/health", tags=["health"])
    def healthcheck() -> JSONResponse:
        engine = get_engine()
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            problems = find_database_role_problems(engine)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                status_code=503,
                content={"status": "unhealthy", "detail": f"database error: {exc.__class__.__name__}"},
            )
        if problems:
            return JSONResponse(
                status_code=503,
                content={"status": "unhealthy", "detail": "database role verification failed"},
            )
        return JSONResponse(status_code=200, content={"status": "ok"})

    app.include_router(auth.router)
    app.include_router(profile.router)
    app.include_router(documents.router)
    app.include_router(shares.router)
    app.include_router(audit.router)

    dist_dir = _resolve_frontend_dist(settings)
    if dist_dir is not None:
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/") or full_path == "api":
                raise HTTPException(status_code=404, detail="API endpoint not found")
            if is_prod and full_path in {"docs", "docs/oauth2-redirect", "redoc", "openapi.json"}:
                raise HTTPException(status_code=404, detail="Not found")
            requested = (dist_dir / full_path).resolve()
            if full_path and requested.is_relative_to(dist_dir) and requested.is_file():
                return FileResponse(str(requested))
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
