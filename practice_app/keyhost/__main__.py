"""Lab key host. Header-tampering tests publish their own public keys here.

It exists so that those tests never need a server outside the private network.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from practice_app.app.settings import safe_bind_address

_FILES: dict[str, bytes] = {}
_MAX_BYTES = 20_000


class Handler(BaseHTTPRequestHandler):
    def do_PUT(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if length > _MAX_BYTES or len(_FILES) > 200:
            self.send_error(413)
            return
        _FILES[self.path] = self.rfile.read(length)
        self.send_response(204)
        self.end_headers()

    def do_GET(self) -> None:
        body = b"ok" if self.path == "/health" else _FILES.get(self.path)
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


if __name__ == "__main__":
    ThreadingHTTPServer((safe_bind_address("auto"), 8081), Handler).serve_forever()
