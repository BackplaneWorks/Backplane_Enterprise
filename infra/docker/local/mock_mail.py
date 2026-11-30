#!/usr/bin/env python3
"""Local HTTPS mock Google Gmail + Microsoft Graph OAuth/mailbox server for zero-AWS E2E."""

import base64
from collections import deque
from datetime import datetime, timezone
import hashlib
import hmac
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
PORT = int(os.environ.get("MOCK_MAIL_PORT", "8446"))

LOCK = threading.Lock()
CODES: dict[str, dict] = {}
ACCESS_TOKENS: dict[str, dict] = {}
REFRESH_TOKENS: dict[str, dict] = {}
INBOX: dict[str, list[dict]] = {"google": [], "microsoft": []}
SENT = deque(maxlen=100)


def b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    pad = (-len(data)) % 4
    return base64.urlsafe_b64decode(data + ("=" * pad))


def run_openssl(args: list[str]):
    subprocess.run(["openssl", *args], capture_output=True, check=True)


def ensure_tls_cert() -> tuple[Path, Path]:
    ca_crt = CA_DIR / "ca.crt"
    ca_key = CA_DIR / "ca.key"
    for _ in range(60):
        if ca_crt.exists() and ca_key.exists():
            break
        time.sleep(0.5)
    if not ca_crt.exists() or not ca_key.exists():
        raise RuntimeError(f"Missing CA files in {CA_DIR}")

    srv_key = Path("/tmp/mock-mail.key")
    srv_crt = Path("/tmp/mock-mail.crt")
    if not srv_crt.exists() or not srv_key.exists():
        ext_cfg = Path("/tmp/mock-mail-ext.cnf")
        csr = Path("/tmp/mock-mail.csr")
        srl = Path("/tmp/mock-mail-ca.srl")
        ext_cfg.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:mock-mail,DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(srv_key)])
        os.chmod(srv_key, 0o600)
        run_openssl(["req", "-new", "-key", str(srv_key), "-subj", "/CN=mock-mail", "-out", str(csr)])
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
                "-CAserial",
                str(srl),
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
        srl.unlink(missing_ok=True)
    return srv_crt, srv_key


def parse_sender(raw_from: str) -> tuple[str, str]:
    s = raw_from.strip()
    if "<" in s and s.endswith(">"):
        name, addr = s.rsplit("<", 1)
        return name.strip(), addr[:-1].strip()
    return "", s


def build_google_message(item: dict) -> dict:
    if "payload" in item:
        return item
    msg_id = item.get("id") or f"gm_{secrets.token_hex(6)}"
    now_ms = str(item.get("receivedAtMs") or int(time.time() * 1000))
    headers = [
        {"name": "From", "value": item.get("from", "orders@pcbfab.com")},
        {"name": "Subject", "value": item.get("subject", "")},
    ]
    if item.get("authResults"):
        headers.append({"name": "Authentication-Results", "value": item["authResults"]})
    text_bytes = item.get("text", "").encode("utf-8")
    return {
        "id": msg_id,
        "internalDate": now_ms,
        "payload": {
            "mimeType": "text/plain",
            "headers": headers,
            "body": {
                "size": len(text_bytes),
                "data": b64url_nopad(text_bytes),
            },
        },
    }


def build_microsoft_message(item: dict) -> dict:
    if "receivedDateTime" in item:
        return item
    msg_id = item.get("id") or f"ms_{secrets.token_hex(6)}"
    received = item.get("receivedAt") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    name, addr = parse_sender(item.get("from", "orders@pcbfab.com"))
    headers = []
    if item.get("authResults"):
        headers.append({"name": "Authentication-Results", "value": item["authResults"]})
    return {
        "id": msg_id,
        "subject": item.get("subject", ""),
        "from": {"emailAddress": {"name": name or addr, "address": addr}},
        "receivedDateTime": received,
        "body": {"contentType": "Text", "content": item.get("text", "")},
        "internetMessageHeaders": headers,
    }


class MockMailHandler(BaseHTTPRequestHandler):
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

    def _read_body(self, limit: int = 256 * 1024) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > limit:
            return b""
        return self.rfile.read(length)

    def _auth_token(self) -> dict | None:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        tok = auth[7:].strip()
        with LOCK:
            return ACCESS_TOKENS.get(tok)

    def _handle_authorize(self, provider: str, q: dict[str, list[str]]):
        redirect_uri = (q.get("redirect_uri") or [""])[0]
        state = (q.get("state") or [""])[0]
        challenge = (q.get("code_challenge") or [""])[0]
        method = (q.get("code_challenge_method") or [""])[0]
        default_email = "orders-inbox@acme.test" if provider == "google" else "purchasing-ms@acme.test"
        email = (q.get("email") or [default_email])[0]
        if not redirect_uri or not state or not challenge or method != "S256":
            self._send_json(400, {"error": "invalid_request"})
            return
        code = f"mc_{secrets.token_urlsafe(18)}"
        with LOCK:
            CODES[code] = {
                "provider": provider,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "mailbox_email": email,
                "expires_at": time.time() + 600,
            }
        sep = "&" if "?" in redirect_uri else "?"
        loc = f"{redirect_uri}{sep}code={urllib.parse.quote(code)}&state={urllib.parse.quote(state)}"
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        path = parsed.path

        if path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if path == "/google/authorize":
            self._handle_authorize("google", q)
            return
        if path == "/microsoft/authorize":
            self._handle_authorize("microsoft", q)
            return
        if path == "/_mock/sent":
            with LOCK:
                items = list(SENT)
            self._send_json(200, {"count": len(items), "sent": items})
            return

        tok = self._auth_token()
        if tok is None:
            self._send_json(401, {"error": "unauthorized"})
            return

        if path == "/gmail/v1/users/me/profile" and tok["provider"] == "google":
            self._send_json(200, {"emailAddress": tok["mailbox_email"]})
            return
        if path == "/gmail/v1/users/me/messages" and tok["provider"] == "google":
            with LOCK:
                msgs = [{"id": m["id"]} for m in INBOX["google"]]
            self._send_json(200, {"messages": msgs})
            return
        if path.startswith("/gmail/v1/users/me/messages/") and tok["provider"] == "google":
            msg_id = urllib.parse.unquote(path[len("/gmail/v1/users/me/messages/") :])
            with LOCK:
                match = next((m for m in INBOX["google"] if m["id"] == msg_id), None)
            if match is None:
                self._send_json(404, {"error": "not_found"})
            else:
                self._send_json(200, match)
            return

        if path == "/v1.0/me" and tok["provider"] == "microsoft":
            self._send_json(200, {"mail": tok["mailbox_email"], "userPrincipalName": tok["mailbox_email"]})
            return
        if path == "/v1.0/me/mailFolders/inbox/messages" and tok["provider"] == "microsoft":
            with LOCK:
                msgs = [{"id": m["id"]} for m in INBOX["microsoft"]]
            self._send_json(200, {"value": msgs})
            return
        if path.startswith("/v1.0/me/messages/") and tok["provider"] == "microsoft":
            msg_id = urllib.parse.unquote(path[len("/v1.0/me/messages/") :])
            with LOCK:
                match = next((m for m in INBOX["microsoft"] if m["id"] == msg_id), None)
            if match is None:
                self._send_json(404, {"error": "not_found"})
            else:
                self._send_json(200, match)
            return

        self._send_json(404, {"error": "not_found"})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/_mock/reset":
            with LOCK:
                CODES.clear()
                ACCESS_TOKENS.clear()
                REFRESH_TOKENS.clear()
                INBOX["google"].clear()
                INBOX["microsoft"].clear()
                SENT.clear()
            self._send_json(200, {"cleared": True})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/_mock/inbox/google", "/_mock/inbox/microsoft"):
            try:
                item = json.loads(self._read_body(1024 * 1024).decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return
            provider = "google" if path.endswith("/google") else "microsoft"
            msg = build_google_message(item) if provider == "google" else build_microsoft_message(item)
            with LOCK:
                INBOX[provider].append(msg)
            self._send_json(201, {"id": msg["id"]})
            return

        if path == "/token" or (path.startswith("/") and path.endswith("/oauth2/v2.0/token")):
            raw = self._read_body().decode("utf-8", errors="replace")
            form = urllib.parse.parse_qs(raw, keep_blank_values=True)
            flat = {k: v[0] if len(v) == 1 else v for k, v in form.items()}
            grant = flat.get("grant_type", "")
            expected_provider = "google" if path == "/token" else "microsoft"

            if grant == "authorization_code":
                code = flat.get("code", "")
                redirect_uri = flat.get("redirect_uri", "")
                verifier = flat.get("code_verifier", "")
                with LOCK:
                    entry = CODES.pop(code, None)
                if (
                    not entry
                    or entry["provider"] != expected_provider
                    or entry["expires_at"] < time.time()
                    or entry["redirect_uri"] != redirect_uri
                ):
                    self._send_json(400, {"error": "invalid_grant"})
                    return
                derived = b64url_nopad(hashlib.sha256(verifier.encode("utf-8")).digest())
                if not hmac.compare_digest(derived, entry["code_challenge"]):
                    self._send_json(400, {"error": "invalid_grant"})
                    return
                access = f"ma_{secrets.token_hex(16)}"
                refresh = f"mr_{secrets.token_hex(16)}"
                info = {"provider": expected_provider, "mailbox_email": entry["mailbox_email"]}
                with LOCK:
                    ACCESS_TOKENS[access] = info
                    REFRESH_TOKENS[refresh] = info
                self._send_json(
                    200,
                    {
                        "access_token": access,
                        "refresh_token": refresh,
                        "expires_in": 3600,
                        "token_type": "Bearer",
                        "scope": "offline_access",
                    },
                )
                return

            if grant == "refresh_token":
                refresh = flat.get("refresh_token", "")
                with LOCK:
                    info = REFRESH_TOKENS.get(refresh)
                if not info or info["provider"] != expected_provider:
                    self._send_json(400, {"error": "invalid_grant"})
                    return
                access = f"ma_{secrets.token_hex(16)}"
                with LOCK:
                    ACCESS_TOKENS[access] = dict(info)
                self._send_json(
                    200,
                    {
                        "access_token": access,
                        "expires_in": 3600,
                        "token_type": "Bearer",
                        "scope": "offline_access",
                    },
                )
                return

            self._send_json(400, {"error": "unsupported_grant_type"})
            return

        tok = self._auth_token()
        if tok is None:
            self._send_json(401, {"error": "unauthorized"})
            return

        if path == "/gmail/v1/users/me/messages/send" and tok["provider"] == "google":
            try:
                body = json.loads(self._read_body(1024 * 1024).decode("utf-8"))
                decoded = b64url_decode(body["raw"]).decode("utf-8", errors="replace")
            except Exception:
                self._send_json(400, {"error": "invalid_message"})
                return
            with LOCK:
                SENT.append({"provider": "google", "receivedAt": int(time.time()), "raw": decoded})
            self._send_json(200, {"id": f"sent_{secrets.token_hex(6)}"})
            return

        if path == "/v1.0/me/sendMail" and tok["provider"] == "microsoft":
            try:
                body = json.loads(self._read_body(1024 * 1024).decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_message"})
                return
            with LOCK:
                SENT.append({"provider": "microsoft", "receivedAt": int(time.time()), "body": body})
            self._send_json(202, {})
            return

        self._send_json(404, {"error": "not_found"})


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

    srv = RobustTlsServer(("0.0.0.0", PORT), MockMailHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    print(f"mock-mail listening on https://0.0.0.0:{PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
