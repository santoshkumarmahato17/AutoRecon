"""Configure and launch the loopback-only dashboard service."""

import argparse
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from autorecon.config import MonitoringSettings, load_settings
from autorecon.core.exceptions import ConfigurationError
from autorecon.dashboard_api.config import DEFAULT_PORT, HOST, DashboardConfig
from autorecon.dashboard_api.database import ReadOnlyDatabase
from autorecon.dashboard_api.errors import DashboardError
from autorecon.dashboard_api.routes import router
from autorecon.storage.events import event_path

_SAFE_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


def create_app(config: DashboardConfig | None = None) -> FastAPI:
    """Create the local API without invoking any CLI or database writer."""
    settings = config or DashboardConfig()
    database = ReadOnlyDatabase(settings.database)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        database.status()
        yield

    application = FastAPI(
        title="AutoRecon Dashboard API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
        lifespan=lifespan,
    )
    application.state.database = database
    application.state.monitoring = settings.monitoring
    application.state.event_db = settings.event_db
    application.state.evidence_path = settings.database
    if settings.frontend_origin is not None:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=[settings.frontend_origin],
            allow_methods=["GET"],
            allow_credentials=False,
        )
    origins = {f"http://{settings.authority}", settings.frontend_origin}

    @application.middleware("http")
    async def local_boundary(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        host = request.headers.getlist("host")
        origin = request.headers.getlist("origin")
        if request.client is None or request.client.host != HOST:
            response = _error(403, "local_only", "The dashboard is available only on loopback.")
        elif host != [settings.authority]:
            response = _error(400, "invalid_host", "Use the configured local dashboard address.")
        elif (
            len(origin) > 1
            or (origin and origin[0] not in origins)
            or request.headers.get("sec-fetch-site") == "cross-site"
        ):
            response = _error(403, "invalid_origin", "This request origin is unavailable.")
        else:
            try:
                response = await call_next(request)
            except Exception:
                response = _error(
                    500, "internal_error", "The dashboard request could not be completed."
                )
            if (
                request.method == "OPTIONS"
                and "access-control-request-method" in request.headers
                and response.status_code == 400
            ):
                response = _error(400, "invalid_preflight", "Browser preflight is unavailable.")
        response.headers.update(_SAFE_HEADERS)
        return response

    @application.exception_handler(DashboardError)
    async def dashboard_error(_: Request, exc: DashboardError) -> JSONResponse:
        return _error(exc.status, exc.code, exc.message)

    @application.exception_handler(RequestValidationError)
    async def validation_error(_: Request, __: RequestValidationError) -> JSONResponse:
        return _error(422, "invalid_input", "Check the resource identifier and query parameters.")

    @application.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        if exc.status_code == 405:
            response = _error(405, "method_not_allowed", "This endpoint accepts GET requests.")
            response.headers["Allow"] = "GET"
            return response
        return _error(exc.status_code, "request_unavailable", "The requested route is unavailable.")

    application.include_router(router)
    return application


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the AutoRecon API on IPv4 loopback.")
    parser.add_argument("--database", type=Path, help="Existing local SQLite assessment file.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Local API port.")
    parser.add_argument("--frontend-origin", help="Optional exact loopback browser origin.")
    parser.add_argument("--config", type=Path, help="Local AutoRecon YAML settings.")
    parser.add_argument(
        "--event-db", type=Path, help="Optional shared event journal in read-only mode."
    )
    args = parser.parse_args()
    try:
        settings = load_settings(args.config)
        monitoring = MonitoringSettings.model_validate(
            settings.model_dump(include=set(MonitoringSettings.model_fields))
        )
        config = DashboardConfig(
            args.database,
            args.port,
            args.frontend_origin,
            monitoring,
            args.event_db or event_path(),
        )
    except (ConfigurationError, ValueError) as exc:
        parser.error(str(exc))
    uvicorn.run(
        create_app(config),
        host=HOST,
        port=config.port,
        access_log=False,
        proxy_headers=False,
        server_header=False,
    )
