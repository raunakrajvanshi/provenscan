"""A stand-in for the AI provider, on this computer. It answers from a script, and costs nothing.

The frameworks talk to it as they would to the real one, so a test sees exactly what they send."""

import json
import sys
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage

Turn = AIMessage | Exception
Script = Callable[[list[BaseMessage]], Turn]
PREFIX = "mcp__provenscan__"
"""The Claude Agent SDK puts this in front of our tools' names."""


def _plain(content: Any) -> str:  # noqa: ANN401
    if isinstance(content, str):
        return content
    blocks: list[dict[str, Any]] = content or []
    return "\n".join(str(block.get("text", "")) for block in blocks)


def read(body: dict[str, Any]) -> list[BaseMessage]:
    """The conversation of a request, in the form that the scripts know."""
    found: list[BaseMessage] = [SystemMessage(_plain(body.get("system")))]
    for message in body["messages"]:
        content = message["content"]
        blocks = [{"type": "text", "text": content}] if isinstance(content, str) else content
        if message["role"] == "system":
            continue  # Claude Code's own note about the computer
        if message["role"] == "assistant":
            calls = [
                {"name": b["name"].removeprefix(PREFIX), "args": b["input"], "id": b["id"]}
                for b in blocks if b["type"] == "tool_use"
            ]  # fmt: skip
            found.append(AIMessage(_plain(blocks), tool_calls=calls))
            continue
        found += [
            ToolMessage(_plain(b["content"]), tool_call_id=b["tool_use_id"])
            for b in blocks if b["type"] == "tool_result"
        ]  # fmt: skip
        if text := _plain([b for b in blocks if b["type"] == "text"]):
            found.append(HumanMessage(text))
    return found


def _events(message: dict[str, Any]) -> Generator[dict[str, Any]]:
    """The same reply in pieces, as the provider streams it."""
    usage = message["usage"]
    start: dict[str, Any] = message | {"content": [], "stop_reason": None}
    begun = usage and usage | {"output_tokens": 1}
    yield {"type": "message_start", "message": start | {"usage": begun}}
    for n, block in enumerate(message["content"]):
        if block["type"] == "tool_use":
            empty, delta = block | {"input": {}}, {
                "type": "input_json_delta", "partial_json": json.dumps(block["input"]),
            }  # fmt: skip
        else:
            empty, delta = block | {"text": ""}, {"type": "text_delta", "text": block["text"]}
        yield {"type": "content_block_start", "index": n, "content_block": empty}
        yield {"type": "content_block_delta", "index": n, "delta": delta}
        yield {"type": "content_block_stop", "index": n}
    delta = {k: message[k] for k in ("stop_reason", "stop_sequence", "stop_details")}
    yield {"type": "message_delta", "delta": delta, "usage": usage}
    yield {"type": "message_stop"}


class Provider:
    """Answers each request to the model with the script's next turn."""

    def __init__(self, script: Script, *, count: bool = False) -> None:
        self.script = script
        self.bodies: list[dict[str, Any]] = []
        self.headers: list[dict[str, str]] = []
        self.other: list[str] = []
        """Requests for anything but a reply of the model."""
        self.address = ""
        self.late = 0.0
        """Seconds between a streamed reply and its end, where the reason for the end is."""
        self._count, self._lock = count, threading.Lock()

    @property
    def seen(self) -> list[list[BaseMessage]]:
        return [read(body) for body in self.bodies]

    @property
    def offered(self) -> list[list[str]]:
        """The names of the tools in each request. One of the framework's own keeps its name."""
        return [
            [tool["name"].removeprefix(PREFIX) for tool in body.get("tools", [])]
            for body in self.bodies
        ]

    def answer(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self.bodies.append(body)
            number = len(self.bodies)
        turn = self.script(read(body))
        if isinstance(turn, Exception):
            error = {"type": "invalid_request_error", "message": str(turn)}
            return 400, {"type": "error", "error": error}
        prefix = PREFIX if any(t["name"].startswith(PREFIX) for t in body.get("tools", [])) else ""
        content: list[dict[str, Any]] = []
        if turn.text:
            content.append({"type": "text", "text": str(turn.text)})
        content += [
            {"type": "tool_use", "id": f"toolu_{number}_{n}", "name": prefix + call["name"],
             "input": call["args"]}
            for n, call in enumerate(turn.tool_calls)
        ]  # fmt: skip
        used = turn.usage_metadata
        cached = (used or {}).get("input_token_details", {}).get("cache_read", 0)
        size = len(json.dumps(body)) // 4  # a rough guess, the same for every framework
        more = turn.response_metadata
        return 200, {
            "id": f"msg_{number}", "type": "message", "role": "assistant", "model": body["model"],
            "content": content, "stop_reason": more.get("stop_reason", "end_turn"),
            "stop_sequence": None, "stop_details": more.get("stop_details"),
            "usage": used and {
                "input_tokens": size if self._count else used["input_tokens"] - cached,
                "output_tokens": used["output_tokens"], "cache_read_input_tokens": cached,
                "cache_creation_input_tokens": 0,
            },
        }  # fmt: skip


@contextmanager
def serve(provider: Provider) -> Generator[Provider]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            pass

        def _send(self, status: int, kind: str, data: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            first, mark, rest = data.partition(b"event: message_delta")
            self.wfile.write(first)
            if provider.late and mark:
                time.sleep(provider.late)
            self.wfile.write(mark + rest)

        def do_GET(self) -> None:
            provider.other.append(f"GET {self.path}")
            self._send(404, "application/json", b"{}")

        do_HEAD = do_GET

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path.partition("?")[0] != "/v1/messages":
                provider.other.append(f"POST {self.path}")
                return self._send(404, "application/json", b"{}")
            body = json.loads(raw)
            provider.headers.append({k.lower(): v for k, v in self.headers.items()})
            status, reply = provider.answer(body)
            if status == 200 and body.get("stream"):
                lines = [f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in _events(reply)]
                return self._send(200, "text/event-stream", "".join(lines).encode())
            return self._send(status, "application/json", json.dumps(reply).encode())

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request: Any, client_address: Any) -> None:  # noqa: ANN401
            """The frameworks hang up without a goodbye. Only other problems are worth a word."""
            if not isinstance(sys.exception(), ConnectionError):
                super().handle_error(request, client_address)

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    provider.address = f"http://127.0.0.1:{server.server_port}"
    try:
        yield provider
    finally:
        server.shutdown()
        server.server_close()
