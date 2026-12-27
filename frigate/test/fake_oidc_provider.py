"""A small OpenID Connect provider for tests. It signs in everybody, never use it.

It is a real HTTP server on loopback, so the tests cover the requests as well.
It can also be started alone: python3 fake_oidc_provider.py PORT
"""

import base64
import hashlib
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

from joserfc import jwt
from joserfc.jwk import ECKey, RSAKey

CLIENT_ID = "frigate"
CLIENT_SECRET = "test secret+/:%"


class FakeOidcProvider:
    def __init__(self, port: int = 0) -> None:
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def do_GET(self) -> None:
                provider.handle_get(self)

            def do_POST(self) -> None:
                if self.path == "/claims":
                    provider.handle_claims(self)
                else:
                    provider.handle_token(self)

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}/oauth2/frigate"
        self.key = ECKey.generate_key("P-256", {"kid": "ec1"})
        self.published_keys = [self.key]
        self.alg = "ES256"
        self.header: dict = {}
        self.claims: dict = {
            "sub": "subject-1",
            "preferred_username": "alice",
            "groups": ["cameras"],
        }
        self.metadata: dict = {}
        # tests replace this to return any token
        self.make_token = self.sign
        self.redirect_discovery_to: str | None = None
        self.requests: list[str] = []
        self.codes: dict[str, dict[str, str]] = {}

    def start(self) -> "FakeOidcProvider":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def use_rsa(self) -> None:
        self.key = RSAKey.generate_key(2048, {"kid": "rsa1"})
        self.published_keys = [self.key]
        self.alg = "RS256"

    def sign(self, claims: dict) -> str:
        header = {"alg": self.alg, "kid": self.key.kid, **self.header}
        return jwt.encode(header, claims, self.key, algorithms=[self.alg])

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        url = urlsplit(handler.path)
        self.requests.append(url.path)
        if url.path == "/oauth2/frigate/.well-known/openid-configuration":
            if self.redirect_discovery_to:
                self.redirect(handler, self.redirect_discovery_to)
                return
            base = self.issuer
            self.answer(
                handler,
                200,
                {
                    "issuer": base,
                    "authorization_endpoint": f"{base}/authorize",
                    "token_endpoint": f"{base}/token",
                    "jwks_uri": f"{base}/keys",
                    **self.metadata,
                },
            )
        elif url.path == "/oauth2/frigate/keys":
            keys = [key.as_dict(private=False) for key in self.published_keys]
            self.answer(handler, 200, {"keys": keys})
        elif url.path == "/oauth2/frigate/authorize":
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            code = f"code-{len(self.codes)}"
            self.codes[code] = query
            target = urlencode({"code": code, "state": query["state"]})
            self.redirect(handler, f"{query['redirect_uri']}?{target}")
        else:
            self.answer(handler, 404, {})

    def handle_claims(self, handler: BaseHTTPRequestHandler) -> None:
        """Change the claims of the next ID tokens, for tests from outside."""
        length = int(handler.headers["content-length"])
        self.claims.update(json.loads(handler.rfile.read(length)))
        self.answer(handler, 200, {})

    def handle_token(self, handler: BaseHTTPRequestHandler) -> None:
        self.requests.append(handler.path)
        length = int(handler.headers["content-length"])
        form = {
            k: v[0] for k, v in parse_qs(handler.rfile.read(length).decode()).items()
        }
        # the form encoded client secret, see RFC 6749 section 2.3.1
        basic = base64.b64encode(f"{CLIENT_ID}:test+secret%2B%2F%3A%25".encode())
        asked = self.codes.pop(form.get("code", ""), None)
        verifier = form.get("code_verifier", "").encode()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest())
        if (
            asked is None
            or handler.headers.get("authorization") != f"Basic {basic.decode()}"
            or "client_secret" in form
            or form.get("grant_type") != "authorization_code"
            or form.get("redirect_uri") != asked["redirect_uri"]
            or asked["code_challenge_method"] != "S256"
            or asked["code_challenge"] != challenge.rstrip(b"=").decode()
        ):
            self.answer(handler, 400, {"error": "invalid_grant"})
            return

        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": CLIENT_ID,
            "exp": now + 300,
            "iat": now,
            "nonce": asked["nonce"],
            **self.claims,
        }
        claims = {k: v for k, v in claims.items() if v is not None}
        self.answer(
            handler,
            200,
            {
                "access_token": "unused",
                "token_type": "Bearer",
                "id_token": self.make_token(claims),
            },
        )

    @staticmethod
    def redirect(handler: BaseHTTPRequestHandler, target: str) -> None:
        handler.send_response(302)
        handler.send_header("Location", target)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    @staticmethod
    def answer(handler: BaseHTTPRequestHandler, status: int, data: dict) -> None:
        body = json.dumps(data).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)


if __name__ == "__main__":
    fake = FakeOidcProvider(int(sys.argv[1]))
    print(fake.issuer, flush=True)
    fake.server.serve_forever()
