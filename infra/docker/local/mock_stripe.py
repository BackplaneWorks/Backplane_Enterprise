#!/usr/bin/env python3
"""Local HTTPS mock Stripe API server for zero-AWS Backplane Enterprise billing E2E."""

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import threading
import time
import urllib.parse

CA_DIR = Path(os.environ.get("OIDC_CA_DIR", "/etc/local-oidc-ca"))
PORT = int(os.environ.get("MOCK_STRIPE_PORT", "8445"))
EXPECTED_KEY = os.environ.get("MOCK_STRIPE_KEY", "sk_test_bp_local_only")
PORTAL_ORIGIN = os.environ.get("BP_PUBLIC_ORIGIN", "http://localhost:8080").rstrip("/")

LOCK = threading.Lock()
REQUESTS = deque(maxlen=500)
WEBHOOKS = deque(maxlen=500)


def run_openssl(args: list[str]):
    subprocess.run(["openssl", *args], capture_output=True, check=True)


def ensure_tls_cert() -> tuple[Path, Path]:
    ca_crt = CA_DIR / "ca.crt"
    ca_key = CA_DIR / "ca.key"
    for _ in range(30):
        if ca_crt.exists() and ca_key.exists():
            break
        time.sleep(0.5)
    if not ca_crt.exists() or not ca_key.exists():
        raise RuntimeError(f"Missing CA files in {CA_DIR}")

    srv_key = CA_DIR / "stripe.key"
    srv_crt = CA_DIR / "stripe.crt"
    if not srv_crt.exists() or not srv_key.exists():
        ext_cfg = CA_DIR / "stripe-ext.cnf"
        csr = CA_DIR / "stripe.csr"
        ext_cfg.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:mock-stripe,DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(srv_key)])
        os.chmod(srv_key, 0o600)
        run_openssl(["req", "-new", "-key", str(srv_key), "-subj", "/CN=mock-stripe", "-out", str(csr)])
        run_openssl(
            [
                "x509",
                "-req",
                "-in",
                str(csr),
                "-CA",
                str(ca_crt),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(srv_crt),
                "-days",
                "825",
                "-sha256",
                "-extfile",
                str(ext_cfg),
            ]
        )
        os.chmod(srv_crt, 0o644)
        csr.unlink(missing_ok=True)
        ext_cfg.unlink(missing_ok=True)
    return srv_crt, srv_key


class MockStripeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.do_handshake()
        super().setup()

    def log_message(self, fmt, *args):
        return

    def _send_json(self, status: int, obj: dict):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        return auth[7:].strip() == EXPECTED_KEY

    def _read_form(self) -> dict[str, list[str]]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 256 * 1024:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return urllib.parse.parse_qs(raw, keep_blank_values=True)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if parsed.path == "/_mock/requests":
            with LOCK:
                items = list(REQUESTS)
            self._send_json(200, {"count": len(items), "requests": items})
            return
        if parsed.path == "/_mock/webhooks":
            with LOCK:
                items = list(WEBHOOKS)
            self._send_json(200, {"count": len(items), "webhooks": items})
            return
        self._send_json(404, {"error": {"type": "invalid_request_error", "code": "not_found"}})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/_mock/requests":
            with LOCK:
                REQUESTS.clear()
            self._send_json(200, {"cleared": True})
            return
        if parsed.path == "/_mock/webhooks":
            with LOCK:
                WEBHOOKS.clear()
            self._send_json(200, {"cleared": True})
            return
        self._send_json(404, {"error": {"type": "invalid_request_error", "code": "not_found"}})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/_mock/webhook" or parsed.path.startswith("/_mock/webhook/"):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(min(max(length, 0), 256 * 1024)) if length > 0 else b""
            channel = parsed.path[len("/_mock/webhook/") :] if parsed.path.startswith("/_mock/webhook/") else "default"
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with LOCK:
                WEBHOOKS.append(
                    {
                        "receivedAt": int(time.time()),
                        "channel": channel,
                        "headers": hdrs,
                        "body": raw.decode("utf-8", errors="replace"),
                    }
                )
            self._send_json(200, {"received": True})
            return

        if not parsed.path.startswith("/v1/"):
            self._send_json(404, {"error": {"type": "invalid_request_error", "code": "not_found"}})
            return

        if not self._check_auth():
            self._send_json(401, {"error": {"type": "invalid_request_error", "code": "api_key_expired"}})
            return

        form = self._read_form()
        flat = {k: v[0] if len(v) == 1 else v for k, v in form.items()}
        with LOCK:
            REQUESTS.append(
                {
                    "receivedAt": int(time.time()),
                    "path": parsed.path,
                    "idempotencyKey": self.headers.get("Idempotency-Key", ""),
                    "form": flat,
                }
            )

        if parsed.path == "/v1/customers":
            cid = f"cus_local_{secrets.token_hex(6)}"
            self._send_json(200, {"id": cid})
            return

        if parsed.path == "/v1/checkout/sessions":
            sid = f"cs_test_{secrets.token_hex(8)}"
            mode = flat.get("mode", "subscription")
            purpose = flat.get("metadata[purpose]", "seats")
            target = (
                f"{PORTAL_ORIGIN}/#/purchasing?mock_checkout={sid}"
                if purpose == "order"
                else f"{PORTAL_ORIGIN}/#/admin/billing?mock_checkout={sid}"
            )
            self._send_json(200, {"id": sid, "mode": mode, "url": target})
            return

        if parsed.path == "/v1/billing_portal/sessions":
            self._send_json(200, {"url": f"{PORTAL_ORIGIN}/#/admin/billing?mock_portal=1"})
            return

        if parsed.path == "/v1/billing/meter_events":
            self._send_json(
                200,
                {
                    "identifier": flat.get("identifier", ""),
                    "event_name": flat.get("event_name", ""),
                },
            )
            return

        self._send_json(404, {"error": {"type": "invalid_request_error", "code": "not_found"}})


class RobustTlsServer(ThreadingHTTPServer):
    def process_request(self, request, client_address):
        t = threading.Thread(target=self.process_request_thread, args=(request, client_address))
        t.daemon = True
        t.start()

    def process_request_thread(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except ssl.SSLError:
            pass
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)


def main():
    srv_crt, srv_key = ensure_tls_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))

    srv = RobustTlsServer(("0.0.0.0", PORT), MockStripeHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    print(f"mock-stripe listening on https://0.0.0.0:{PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
