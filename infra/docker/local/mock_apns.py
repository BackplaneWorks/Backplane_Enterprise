#!/usr/bin/env python3
"""Local mock APNs HTTP server for zero-AWS Backplane Enterprise testing."""

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time
import urllib.parse
import uuid

LOCK = threading.Lock()
PUSHES = deque(maxlen=500)
NEXT_OVERRIDES = deque()


class MockApnsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send_json(self, status: int, obj: dict, headers: dict | None = None):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 1024 * 1024:
            return b""
        return self.rfile.read(length)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if parsed.path == "/_mock/pushes":
            with LOCK:
                items = list(PUSHES)
            self._send_json(200, {"count": len(items), "pushes": items})
            return
        self._send_json(404, {"error": "not found"})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/_mock/pushes":
            with LOCK:
                PUSHES.clear()
                NEXT_OVERRIDES.clear()
            self._send_json(200, {"cleared": True})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        body = self._read_body()

        if parsed.path == "/_mock/next-status":
            try:
                spec = json.loads(body.decode("utf-8") or "{}")
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid json"})
                return
            status = int(spec.get("status", 410))
            reason = str(spec.get("reason", "Unregistered"))
            with LOCK:
                NEXT_OVERRIDES.append({"status": status, "reason": reason})
            self._send_json(200, {"queued": {"status": status, "reason": reason}})
            return

        if parsed.path.startswith("/3/device/"):
            token = parsed.path[len("/3/device/") :]
            try:
                payload = json.loads(body.decode("utf-8") or "{}")
            except json.JSONDecodeError:
                self._send_json(400, {"reason": "BadPayload"})
                return

            apns_id = str(uuid.uuid4())
            with LOCK:
                override = NEXT_OVERRIDES.popleft() if NEXT_OVERRIDES else None
                status = override["status"] if override else 200
                reason = override["reason"] if override else None
                PUSHES.append(
                    {
                        "receivedAt": int(time.time()),
                        "deviceToken": token,
                        "apnsId": apns_id,
                        "status": status,
                        "reason": reason,
                        "topic": self.headers.get("apns-topic", ""),
                        "pushType": self.headers.get("apns-push-type", ""),
                        "priority": self.headers.get("apns-priority", ""),
                        "collapseId": self.headers.get("apns-collapse-id", ""),
                        "hasAuth": bool(self.headers.get("authorization")),
                        "payload": payload,
                    }
                )

            if status == 200:
                self.send_response(200)
                self.send_header("apns-id", apns_id)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send_json(status, {"reason": reason}, headers={"apns-id": apns_id})
            return

        self._send_json(404, {"error": "not found"})


def main():
    port = int(os.environ.get("MOCK_APNS_PORT", "8099"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), MockApnsHandler)
    print(f"mock-apns listening on 0.0.0.0:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
