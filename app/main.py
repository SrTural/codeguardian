"""FastAPI application entrypoint for CodeGuardian."""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from api.routes import router
from app.config import settings


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
    )

    @app.middleware("http")
    async def limit_request_body(request: Request, call_next):
        transfer_encoding = request.headers.get("transfer-encoding", "").lower()
        if "chunked" in transfer_encoding:
            return JSONResponse(
                status_code=411,
                content={"detail": "chunked request bodies are not accepted"},
            )

        raw = request.headers.get("content-length")
        if raw is not None:
            try:
                content_length = int(raw)
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "invalid content-length"},
                )
            if content_length < 0 or content_length > settings.max_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "request body too large"},
                )
        return await call_next(request)

    app.include_router(router)
    return app


app = create_app()