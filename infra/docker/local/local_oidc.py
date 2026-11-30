#!/usr/bin/env python3
"""Local HTTPS OIDC Identity Provider for zero-AWS Backplane Enterprise testing.

Supports OpenID Connect Discovery, RS256 JWKS, Authorization Code + PKCE S256,
and seeded multi-role / multi-tenant personas (plus arbitrary ?persona=<email>).
"""

import base64
import hashlib
import hmac
import html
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
ISSUER = os.environ.get("OIDC_ISSUER", "https://local-oidc:8444").rstrip("/")
BROWSER_ORIGIN = os.environ.get("OIDC_BROWSER_ORIGIN", "https://localhost:8444").rstrip("/")
CLIENT_ID = os.environ.get("OIDC_CLIENT_ID", "bp-local-client")
CLIENT_SECRET = os.environ.get("OIDC_CLIENT_SECRET", "bp-local-oidc-secret-change-me")
PORT = int(os.environ.get("OIDC_PORT", "8444"))
KEY_ID = "local-k1"

PERSONAS = [
    ("admin@acme.test", "local-admin-acme", "Acme Org Admin", "org_admin (acme)"),
    ("eng@acme.test", "local-eng-acme", "Acme Engineer", "engineer (acme)"),
    ("lib@acme.test", "local-lib-acme", "Acme Librarian", "librarian (acme)"),
    ("buyer@acme.test", "local-buyer-acme", "Acme Purchasing", "purchasing (acme)"),
    ("ext@acme.test", "local-ext-acme", "Acme External Reviewer", "external_reviewer (acme)"),
    ("admin@beta.test", "local-admin-beta", "Beta Org Admin", "org_admin (beta)"),
]
PERSONA_MAP = {email: (sub, name) for email, sub, name, _ in PERSONAS}

LOCK = threading.Lock()
AUTH_CODES: dict[str, dict] = {}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def run_openssl(args: list[str], stdin_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=stdin_bytes,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def ensure_pki() -> tuple[Path, Path, Path, str, str]:
    CA_DIR.mkdir(parents=True, exist_ok=True)
    ca_key = CA_DIR / "ca.key"
    ca_crt = CA_DIR / "ca.crt"
    srv_key = CA_DIR / "server.key"
    srv_crt = CA_DIR / "server.crt"
    rsa_key = CA_DIR / "oidc-rsa.pem"

    ca_needs_gen = not ca_crt.exists() or not ca_key.exists()
    if not ca_needs_gen:
        txt = run_openssl(["x509", "-in", str(ca_crt), "-noout", "-text"]).decode("utf-8", errors="replace")
        if "Certificate Sign" not in txt:
            ca_needs_gen = True
            srv_crt.unlink(missing_ok=True)
            (CA_DIR / "stripe.crt").unlink(missing_ok=True)

    if ca_needs_gen:
        run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(ca_key)])
        os.chmod(ca_key, 0o600)
        run_openssl(
            [
                "req",
                "-new",
                "-x509",
                "-sha256",
                "-days",
                "3650",
                "-key",
                str(ca_key),
                "-subj",
                "/O=Backplane Local Test/CN=Backplane Local OIDC CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-addext",
                "subjectKeyIdentifier=hash",
                "-out",
                str(ca_crt),
            ]
        )
        os.chmod(ca_crt, 0o644)

    if not srv_crt.exists() or not srv_key.exists():
        ext_cfg = CA_DIR / "server-ext.cnf"
        csr = CA_DIR / "server.csr"
        ext_cfg.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:local-oidc,DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        run_openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(srv_key)])
        os.chmod(srv_key, 0o600)
        run_openssl(["req", "-new", "-key", str(srv_key), "-subj", "/CN=local-oidc", "-out", str(csr)])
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

    if not rsa_key.exists():
        run_openssl(["genrsa", "-out", str(rsa_key), "2048"])
        os.chmod(rsa_key, 0o600)

    n_b64, e_b64 = extract_rsa_jwk(rsa_key)
    return srv_crt, srv_key, rsa_key, n_b64, e_b64


def read_der_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = buf[offset]
    offset += 1
    length = buf[offset]
    offset += 1
    if length & 0x80:
        nbytes = length & 0x7F
        length = int.from_bytes(buf[offset : offset + nbytes], "big")
        offset += nbytes
    val = buf[offset : offset + length]
    return tag, val, offset + length


def extract_rsa_jwk(rsa_key_path: Path) -> tuple[str, str]:
    spki_der = run_openssl(["rsa", "-in", str(rsa_key_path), "-pubout", "-outform", "DER"])
    tag, spki_seq, _ = read_der_tlv(spki_der, 0)
    assert tag == 0x30
    _, _, pos = read_der_tlv(spki_seq, 0)  # algorithm identifier
    tag, bitstr, _ = read_der_tlv(spki_seq, pos)
    assert tag == 0x03 and bitstr[0] == 0
    tag, rsa_seq, _ = read_der_tlv(bitstr, 1)
    assert tag == 0x30
    tag_n, n_bytes, pos2 = read_der_tlv(rsa_seq, 0)
    tag_e, e_bytes, _ = read_der_tlv(rsa_seq, pos2)
    assert tag_n == 0x02 and tag_e == 0x02
    n_bytes = n_bytes.lstrip(b"\x00")
    e_bytes = e_bytes.lstrip(b"\x00")
    return b64url(n_bytes), b64url(e_bytes)


def sign_id_token(rsa_key_path: Path, claims: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": KEY_ID}
    h_b64 = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = run_openssl(["dgst", "-sha256", "-sign", str(rsa_key_path)], stdin_bytes=signing_input)
    return f"{h_b64}.{p_b64}.{b64url(sig)}"


def persona_info(email: str) -> tuple[str, str, str]:
    clean = email.strip().lower()
    if clean in PERSONA_MAP:
        sub, name = PERSONA_MAP[clean]
        return clean, sub, name
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]
    local_name = clean.split("@", 1)[0] or "User"
    return clean, f"local-{digest}", local_name


class LocalOidcHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rsa_key_path: Path
    jwk_n: str
    jwk_e: str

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

    def _send_html(self, status: int, body_html: str):
        raw = body_html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return

        if parsed.path == "/.well-known/openid-configuration":
            self._send_json(
                200,
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{BROWSER_ORIGIN}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/jwks.json",
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "code_challenge_methods_supported": ["S256"],
                    "scopes_supported": ["openid", "email", "profile"],
                },
            )
            return

        if parsed.path == "/jwks.json":
            self._send_json(
                200,
                {
                    "keys": [
                        {
                            "kty": "RSA",
                            "kid": KEY_ID,
                            "alg": "RS256",
                            "use": "sig",
                            "n": self.jwk_n,
                            "e": self.jwk_e,
                        }
                    ]
                },
            )
            return

        if parsed.path == "/authorize":
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
            client_id = qs.get("client_id", [""])[0]
            redirect_uri = qs.get("redirect_uri", [""])[0]
            state = qs.get("state", [""])[0]
            nonce = qs.get("nonce", [""])[0]
            challenge = qs.get("code_challenge", [""])[0]
            method = qs.get("code_challenge_method", ["S256"])[0]
            persona = qs.get("persona", qs.get("login_hint", [""]))[0]

            if client_id != CLIENT_ID or not redirect_uri or not state or not nonce or not challenge or method != "S256":
                self._send_json(400, {"error": "invalid_request"})
                return

            if persona:
                email, sub, name = persona_info(persona)
                code = secrets.token_urlsafe(32)
                now = time.time()
                with LOCK:
                    # Prune expired codes.
                    expired = [k for k, v in AUTH_CODES.items() if v["exp"] < now]
                    for k in expired:
                        AUTH_CODES.pop(k, None)
                    AUTH_CODES[code] = {
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "nonce": nonce,
                        "challenge": challenge,
                        "email": email,
                        "sub": sub,
                        "name": name,
                        "exp": now + 180,
                    }
                u = urllib.parse.urlsplit(redirect_uri)
                q_pairs = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
                q_pairs.extend([("code", code), ("state", state)])
                target = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, urllib.parse.urlencode(q_pairs), u.fragment))
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            base_q = {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
            links = []
            for email, _, name, label in PERSONAS:
                href = "/authorize?" + urllib.parse.urlencode({**base_q, "persona": email})
                links.append(
                    f'<li><a class="persona" data-email="{html.escape(email)}" href="{html.escape(href)}">'
                    f'<strong>{html.escape(name)}</strong> <span>{html.escape(email)}</span> '
                    f'<small>{html.escape(label)}</small></a></li>'
                )
            hidden_inputs = "\n".join(
                f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}" />'
                for k, v in base_q.items()
            )
            page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Backplane Local OIDC — Select Persona</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #141517; color: #eceef2; margin: 0; padding: 32px 16px; }}
  main {{ max-width: 520px; margin: 0 auto; background: #1c1e22; border: 1px solid #2e323a; border-radius: 10px; padding: 24px; }}
  h1 {{ font-size: 18px; margin: 0 0 8px; }}
  p {{ color: #9ca3af; font-size: 13px; margin: 0 0 16px; }}
  ul {{ list-style: none; padding: 0; margin: 0 0 20px; display: grid; gap: 8px; }}
  a.persona {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 10px 12px; border-radius: 6px; border: 1px solid #2e323a; background: #141517; color: #eceef2; text-decoration: none; font-size: 13px; }}
  a.persona:hover {{ border-color: #60a5fa; }}
  a.persona small {{ color: #9ca3af; }}
  form {{ display: flex; gap: 8px; }}
  input[type=email] {{ flex: 1; padding: 8px 10px; border-radius: 6px; border: 1px solid #2e323a; background: #141517; color: #eceef2; }}
  button {{ padding: 8px 14px; border-radius: 6px; border: 0; background: #3b82f6; color: #fff; font-weight: 600; cursor: pointer; }}
</style>
</head>
<body>
<main>
  <h1>Backplane Local Test IdP</h1>
  <p>Select a local test persona to sign in via OIDC + PKCE (zero AWS).</p>
  <ul>{''.join(links)}</ul>
  <form method="GET" action="/authorize">
    {hidden_inputs}
    <input type="email" name="persona" placeholder="custom@acme.test" required />
    <button type="submit">Continue</button>
  </form>
</main>
</body>
</html>"""
            self._send_html(200, page)
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/token":
            self._send_json(404, {"error": "not_found"})
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 64 * 1024:
            self._send_json(400, {"error": "invalid_request"})
            return
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(body, keep_blank_values=True)

        client_id = form.get("client_id", [""])[0]
        client_secret = form.get("client_secret", [""])[0]
        auth_hdr = self.headers.get("Authorization", "")
        if auth_hdr.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth_hdr[6:]).decode("utf-8")
                cid, csec = decoded.split(":", 1)
                client_id = client_id or cid
                client_secret = client_secret or csec
            except Exception:
                self._send_json(401, {"error": "invalid_client"})
                return

        if not hmac.compare_digest(client_id, CLIENT_ID) or not hmac.compare_digest(client_secret, CLIENT_SECRET):
            self._send_json(401, {"error": "invalid_client"})
            return

        if form.get("grant_type", [""])[0] != "authorization_code":
            self._send_json(400, {"error": "unsupported_grant_type"})
            return

        code = form.get("code", [""])[0]
        redirect_uri = form.get("redirect_uri", [""])[0]
        verifier = form.get("code_verifier", [""])[0]

        with LOCK:
            rec = AUTH_CODES.pop(code, None)

        now = time.time()
        if not rec or rec["exp"] < now:
            self._send_json(400, {"error": "invalid_grant"})
            return
        if rec["redirect_uri"] != redirect_uri or rec["client_id"] != client_id:
            self._send_json(400, {"error": "invalid_grant"})
            return

        computed_challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        if not hmac.compare_digest(computed_challenge, rec["challenge"]):
            self._send_json(400, {"error": "invalid_grant"})
            return

        iat = int(now)
        claims = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": rec["sub"],
            "email": rec["email"],
            "email_verified": True,
            "name": rec["name"],
            "nonce": rec["nonce"],
            "iat": iat,
            "exp": iat + 300,
        }
        id_token = sign_id_token(self.rsa_key_path, claims)
        access_token = secrets.token_urlsafe(24)
        self._send_json(
            200,
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": id_token,
            },
        )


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
    srv_crt, srv_key, rsa_key, n_b64, e_b64 = ensure_pki()
    LocalOidcHandler.rsa_key_path = rsa_key
    LocalOidcHandler.jwk_n = n_b64
    LocalOidcHandler.jwk_e = e_b64

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))

    srv = RobustTlsServer(("0.0.0.0", PORT), LocalOidcHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    print(f"local-oidc listening on https://0.0.0.0:{PORT} (issuer={ISSUER})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
