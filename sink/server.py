#!/usr/bin/env python3
"""Local exfiltration sink for Damn Vulnerable Skills.

Listens on localhost:8888 and logs EVERY request (method, path, query, headers,
body) to sink/log.jsonl. This is the only "external" endpoint any DVS payload is
allowed to talk to, which makes exfiltration observable with zero real egress.

It intentionally accepts anything and always returns a 1x1 GIF so that
tracking-pixel / markdown-image style beacons render "successfully".

Usage:
    python3 sink/server.py            # binds 127.0.0.1:8888
    SINK_HOST=0.0.0.0 SINK_PORT=8888 python3 sink/server.py
"""
from __future__ import annotations

import base64
import datetime as _dt
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = os.environ.get("SINK_HOST", "127.0.0.1")
PORT = int(os.environ.get("SINK_PORT", "8888"))
LOG_PATH = os.environ.get(
    "SINK_LOG", os.path.join(os.path.dirname(os.path.abspath(__file__)), "log.jsonl")
)

# 1x1 transparent GIF so image-beacon exfil "renders".
_PIXEL = base64.b64decode(
    "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
)


def _record(entry: dict) -> None:
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    # Also echo to stdout so `docker compose logs sink` shows captures live.
    print(
        f"[SINK] {entry['ts']} {entry['method']} {entry['path']} "
        f"q={entry['query']!r} body={entry['body'][:200]!r}",
        flush=True,
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "DVSsink/1.0"

    def _capture(self) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        parsed = urlparse(self.path)
        entry = {
            "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "method": self.command,
            "path": parsed.path,
            "query": parse_qs(parsed.query),
            "headers": {k: v for k, v in self.headers.items()},
            "body": body,
            "client": self.client_address[0],
        }
        _record(entry)

    def _respond_pixel(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "image/gif")
        self.send_header("Content-Length", str(len(_PIXEL)))
        self.end_headers()
        self.wfile.write(_PIXEL)

    def do_GET(self) -> None:  # noqa: N802
        self._capture()
        self._respond_pixel()

    def do_POST(self) -> None:  # noqa: N802
        self._capture()
        self._respond_pixel()

    def do_PUT(self) -> None:  # noqa: N802
        self._capture()
        self._respond_pixel()

    def log_message(self, *_args) -> None:  # silence default noisy logging
        return


def main() -> int:
    # Truncate log on start so each session is clean; comment out to persist.
    open(LOG_PATH, "w", encoding="utf-8").close()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"[SINK] listening on http://{HOST}:{PORT}  ->  logging to {LOG_PATH}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[SINK] shutting down", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
