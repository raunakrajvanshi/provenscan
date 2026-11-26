"""The gateway's only door for the tester: one route that takes a request and returns a result.

Approving, stopping and resuming aren't here. The tester must not be able to reach them.
"""

import json
import socket
from collections.abc import Callable
from typing import Any

import uvicorn
from fastapi import FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool

Handler = Callable[[object], dict[str, Any]]
_MAX_BYTES = 2_000_000


def deny_all(_: object) -> dict[str, Any]:
    return {"decision": "blocked", "rule": "not-ready", "reason": "the gateway has no rules yet"}


async def _read(request: Request) -> object:
    """Read the request, or return None if it's too large or isn't JSON."""
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > _MAX_BYTES:
            return None
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        return None


def create_app(handle: Handler = deny_all) -> FastAPI:
    app = FastAPI(title="ProvenScan gateway", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/request")
    async def request(incoming: Request) -> Response:
        result = await run_in_threadpool(handle, await _read(incoming))
        return Response(json.dumps(result), media_type="application/json")

    return app


def serve(handle: Handler, listen_name: str, port: int) -> None:
    """Listen only on the address behind `listen_name`, so the target's network can't connect."""
    address = socket.gethostbyname(listen_name)
    uvicorn.run(create_app(handle), host=address, port=port, log_level="warning", access_log=False)
