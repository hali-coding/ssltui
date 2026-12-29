"""An in-memory S3 server with conditional PUTs, for tests without MinIO."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape


@contextmanager
def serve() -> Iterator[str]:
    """Run a server with one bucket, ``test``; yield its URL."""
    objects: dict[str, bytes] = {}
    lock = threading.Lock()

    def etag(data: bytes) -> str:
        return f'"{hashlib.md5(data).hexdigest()}"'

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: object) -> None:
            pass

        def _reply(self, status: int, body: bytes = b"", tag: str = "") -> None:
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            if tag:
                self.send_header("ETag", tag)
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, code: str) -> None:
            self._reply(status, f"<Error><Code>{code}</Code></Error>".encode())

        def _key(self) -> str | None:
            bucket, _, key = unquote(urlsplit(self.path).path)[1:].partition("/")
            if bucket == "test" and "Signature=" in self.headers["Authorization"]:
                return key
            self._error(404, "NoSuchBucket")
            return None

        def do_GET(self) -> None:
            key = self._key()
            if key is None:
                return
            with lock:
                if key == "":
                    prefix = parse_qs(urlsplit(self.path).query)["prefix"][0]
                    listed = "".join(
                        f"<Contents><Key>{escape(k)}</Key></Contents>"
                        for k in sorted(objects)
                        if k.startswith(prefix)
                    )
                    ns = "http://s3.amazonaws.com/doc/2006-03-01/"
                    xml = f'<ListBucketResult xmlns="{ns}">{listed}</ListBucketResult>'
                    self._reply(200, xml.encode())
                elif key in objects:
                    self._reply(200, objects[key], etag(objects[key]))
                else:
                    self._error(404, "NoSuchKey")

        def do_PUT(self) -> None:
            data = self.rfile.read(int(self.headers["Content-Length"]))
            key = self._key()
            if key is None:
                return
            with lock:
                current = etag(objects[key]) if key in objects else None
                match = self.headers["If-Match"]
                if (match is not None and match != current) or (
                    self.headers["If-None-Match"] == "*" and current is not None
                ):
                    self._error(412, "PreconditionFailed")
                    return
                objects[key] = data
                self._reply(200, tag=etag(data))

        def do_DELETE(self) -> None:
            key = self._key()
            if key is not None:
                with lock:
                    objects.pop(key, None)
                self._reply(204)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
