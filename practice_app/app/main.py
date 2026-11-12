"""Builds and starts the practice app."""

from collections.abc import Awaitable, Callable

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from practice_app.app.db import reset_or_mark_unusable
from practice_app.app.lab import Lab
from practice_app.app.routes import accounts, clinical, lookups, services
from practice_app.app.settings import UNUSABLE_MARKER, Settings, safe_bind_address

PORT = 8080


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(
        title="Clinic records API",
        version="1.0.0",
        description="Fictional clinic records. All data is generated.",
        generate_unique_id_function=lambda route: f"{'_'.join(map(str, route.tags))}_{route.name}",
    )
    lab = Lab(settings)

    @app.middleware("http")
    async def refuse_dirty_data(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if UNUSABLE_MARKER.exists():
            return JSONResponse({"detail": "Environment needs a reset"}, 503)
        return await call_next(request)

    @app.get("/health", tags=["system"], summary="Health check")
    def health() -> dict[str, str]:
        lab.one("SELECT 1 AS ok")
        return {"status": "ok"}

    for module in (accounts, lookups, clinical, services):
        module.add(app, lab)
    return app


def main() -> None:
    address = safe_bind_address("auto")
    settings = Settings.from_env()
    reset_or_mark_unusable(settings)
    uvicorn.run(create_app(settings), host=address, port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
