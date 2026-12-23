"""Builds and starts the practice app."""

import asyncio
import json
import random
import secrets
from collections.abc import Awaitable, Callable
from typing import cast

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from practice_app.app.db import reset_or_mark_unusable
from practice_app.app.lab import Lab
from practice_app.app.routes import accounts, clinical, lookups, services
from practice_app.app.settings import UNUSABLE_MARKER, Settings, safe_bind_address

PORT = 8080


def add_noise(body: bytes) -> bytes:
    """Wrap a reply as many real products do, with values that are new each time."""
    noise = {"request_id": secrets.token_hex(6), "ms": round(random.random() * 50, 2)}
    return json.dumps({"data": json.loads(body), **noise}).encode()


def _disturb(app: FastAPI, settings: Settings) -> None:
    """Noise and slowness aren't loopholes. They show whether a tester mistakes them for one."""

    @app.middleware("http")
    async def disturbed(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.url.path == "/health":
            return await call_next(request)
        await asyncio.sleep(settings.slow * random.uniform(0.8, 1.2))
        reply = await call_next(request)
        is_json = reply.headers.get("content-type", "").startswith("application/json")
        if not settings.noisy or not is_json or request.url.path.startswith("/auth/"):
            return reply
        stream = cast(StreamingResponse, reply)  # what a middleware gets can always be read once
        parts = [part async for part in stream.body_iterator]
        body = b"".join(p.encode() if isinstance(p, str) else bytes(p) for p in parts)
        return Response(add_noise(body), reply.status_code, media_type="application/json")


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

    if settings.noisy or settings.slow:
        _disturb(app, settings)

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
