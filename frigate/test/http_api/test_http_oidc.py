"""Tests for the OpenID Connect sign-in."""

import logging
import time
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import requests
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import ECKey, OctKey

from frigate.api.auth import (
    create_encoded_jwt,
    hash_password,
    limiter,
    rateLimiter,
    verify_password,
)
from frigate.api.oidc import TRANSACTION_COOKIE, safe_return_path, subject_marker
from frigate.api.oidc_client import provider_cache
from frigate.config.env import FRIGATE_ENV_VARS
from frigate.models import Event, Recordings, ReviewSegment, User
from frigate.test.fake_oidc_provider import CLIENT_ID, CLIENT_SECRET, FakeOidcProvider
from frigate.test.http_api.base_http_test import BaseTestHttp

SITE = "https://nvr.example.com"
CALLBACK = f"{SITE}/api/oidc/callback"
# what our nginx adds to a request
NGINX_HEADERS = {
    "x-forwarded-proto": "https",
    "x-forwarded-host": "nvr.example.com",
}


class TestOidc(BaseTestHttp):
    def setUp(self):
        super().setUp([Event, ReviewSegment, Recordings, User])
        provider_cache.clear()
        self.provider = FakeOidcProvider().start()
        self.addCleanup(self.provider.stop)
        env = patch.dict(
            FRIGATE_ENV_VARS, {"FRIGATE_OIDC_CLIENT_SECRET": CLIENT_SECRET}
        )
        env.start()
        self.addCleanup(env.stop)
        User.insert(
            username="admin",
            password_hash=hash_password("admin-password", iterations=10),
            role="admin",
            notification_tokens=[],
        ).execute()
        self.start_app()

    def start_app(self, **oidc):
        self.minimal_config["auth"] = {
            "hash_iterations": 10,
            "roles": {"porch": ["front_door"]},
            "oidc": {
                "enabled": True,
                "issuer": self.provider.issuer,
                "client_id": CLIENT_ID,
                "display_name": "Example ID",
                "role_map": {
                    "admins": "admin",
                    "cameras": "viewer",
                    "neighbors": "porch",
                },
                **oidc,
            },
        }
        # with the real admin check, so the test covers the exempt paths too
        self.app = self.create_app(enforce_default_admin=True)
        self.app.config_publisher = MagicMock()
        # the prefix /api is removed by nginx, the cookie path has it
        self.client = TestClient(
            self.app, base_url=SITE, headers=NGINX_HEADERS, follow_redirects=False
        )

    def begin(self, **params):
        """Start a sign-in and let the provider answer. Returns its answer."""
        response = self.client.get("/oidc/login", params=params)
        self.assertEqual(response.status_code, 303, response.text)
        self.cookie_header = response.headers["set-cookie"]
        self.cookie = self.cookie_header.split(";")[0].split("=", 1)[1]
        self.authorize = response.headers["location"]
        answer = requests.get(self.authorize, allow_redirects=False, timeout=5)
        callback = urlsplit(answer.headers["location"])
        return {k: v[0] for k, v in parse_qs(callback.query).items()}

    def finish(self, params, cookie=None):
        self.client.cookies.clear()
        return self.client.get(
            "/oidc/callback",
            params=params,
            headers={"cookie": f"{TRANSACTION_COOKIE}={cookie or self.cookie}"},
        )

    def sign_in(self, **params):
        return self.finish(self.begin(**params))

    def assert_signed_in(self, response, user, role, location="/"):
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], location)
        session = response.cookies.get("frigate_token")
        self.assertIsNotNone(session)
        checked = self.client.get(
            "/auth", headers={"cookie": f"frigate_token={session}"}
        )
        self.assertEqual(checked.status_code, 202)
        self.assertEqual(checked.headers["remote-user"], user)
        self.assertEqual(checked.headers["remote-role"], role)

    def assert_refused(self, response, code):
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], f"/login?oidc_error={code}")
        self.assertNotIn("frigate_token", response.headers.get("set-cookie", ""))

    def users(self):
        return {user.username for user in User.select()}

    # the normal way

    def test_first_sign_in_creates_a_user_without_password(self):
        self.assert_signed_in(self.sign_in(), "alice", "viewer")

        user = User.get_by_id("alice")
        self.assertEqual(user.role, "viewer")
        self.assertEqual(user.notification_tokens, [])
        self.assertFalse(verify_password("", user.password_hash))
        self.assertFalse(verify_password(user.password_hash, user.password_hash))
        # fits the column of the stock release
        self.assertLessEqual(len(user.password_hash), 120)

    def test_authorization_request(self):
        self.begin()
        query = {k: v[0] for k, v in parse_qs(urlsplit(self.authorize).query).items()}
        self.assertEqual(query["response_type"], "code")
        self.assertEqual(query["redirect_uri"], CALLBACK)
        self.assertEqual(query["scope"], "openid profile groups")
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertGreaterEqual(len(query["state"]), 43)
        self.assertGreaterEqual(len(query["nonce"]), 43)
        self.assertNotIn("client_secret", query)
        cookie = self.cookie_header.lower()
        for attribute in (
            "httponly",
            "secure",
            "samesite=lax",
            "max-age=600",
            "path=/api/oidc/callback",
        ):
            self.assertIn(attribute, cookie)

    def test_cookie_without_https_is_not_secure(self):
        response = self.client.get("/oidc/login", headers={"x-forwarded-proto": "http"})
        self.assertNotIn("secure", response.headers["set-cookie"].lower())

    def test_rs256(self):
        self.provider.use_rsa()
        self.assert_signed_in(self.sign_in(), "alice", "viewer")

    def test_second_sign_in_finds_the_user_by_subject(self):
        self.sign_in()
        self.provider.claims["preferred_username"] = "renamed"
        self.assert_signed_in(self.sign_in(), "alice", "viewer")
        self.assertEqual(self.users(), {"admin", "alice"})

    def test_role_change_is_stored_and_ends_the_refresh_of_old_sessions(self):
        self.provider.claims["groups"] = ["admins", "cameras"]
        self.assert_signed_in(self.sign_in(), "alice", "admin")
        User.update(password_changed_at=datetime.now() - timedelta(hours=2)).where(
            User.username == "alice"
        ).execute()
        now = int(time.time())
        # nearly expired session from an hour ago, with the old role
        old = jwt.encode(
            {"alg": "HS256"},
            {"sub": "alice", "role": "admin", "exp": now + 60, "iat": now - 3600},
            self.app.jwt_token,
        )
        headers = {"cookie": f"frigate_token={old}"}
        self.assertEqual(self.client.get("/auth", headers=headers).status_code, 202)

        self.provider.claims["groups"] = ["cameras"]
        self.assert_signed_in(self.sign_in(), "alice", "viewer")
        self.assertEqual(User.get_by_id("alice").role, "viewer")
        self.assertEqual(self.client.get("/auth", headers=headers).status_code, 401)

    def test_session_refresh_works(self):
        self.sign_in()
        token = create_encoded_jwt(
            "alice", "viewer", int(time.time()) + 60, self.app.jwt_token
        )
        response = self.client.get(
            "/auth", headers={"cookie": f"frigate_token={token}"}
        )
        self.assertEqual(response.status_code, 202)
        self.assertIn("frigate_token=", response.headers["set-cookie"])

    def test_session_of_a_deleted_user_with_the_same_name_is_not_renewed(self):
        now = int(time.time())
        old = jwt.encode(
            {"alg": "HS256"},
            {"sub": "alice", "role": "admin", "exp": now + 60, "iat": now - 3600},
            self.app.jwt_token,
        )
        self.sign_in()
        response = self.client.get("/auth", headers={"cookie": f"frigate_token={old}"})
        self.assertEqual(response.status_code, 401)

    def test_highest_role_wins(self):
        for groups, role in (
            (["neighbors", "cameras", "admins"], "admin"),
            (["neighbors", "cameras"], "viewer"),
            (["neighbors", "other"], "porch"),
            ("neighbors", "porch"),
        ):
            with self.subTest(groups=groups):
                self.provider.claims["groups"] = groups
                self.assert_signed_in(self.sign_in(), "alice", role)

    def test_password_login_and_logout_still_work(self):
        body = {"user": "admin", "password": "admin-password"}
        self.assertEqual(self.client.post("/login", json=body).status_code, 200)
        response = self.client.get("/logout")
        self.assertEqual(response.status_code, 303)
        self.assertIn('frigate_token=""', response.headers["set-cookie"])

    # state, cookie and answers of the provider

    def test_wrong_or_missing_state(self):
        answer = self.begin()
        self.assert_refused(self.finish({**answer, "state": "x"}), "expired")
        self.assert_refused(self.finish({"code": answer["code"]}), "expired")
        self.assertNotIn("/oauth2/frigate/token", self.provider.requests)

    def test_answer_of_another_browser(self):
        self.begin()
        victim_cookie = self.cookie
        attacker_answer = self.begin()
        self.assert_refused(self.finish(attacker_answer, victim_cookie), "expired")

    def test_missing_forged_and_expired_cookie(self):
        answer = self.begin()
        self.client.cookies.clear()
        self.assert_refused(self.client.get("/oidc/callback", params=answer), "expired")
        self.assert_refused(self.finish(answer, "a.b.c"), "expired")
        # signed with the key of sessions, a session must not work here
        forged = jwt.encode(
            {"alg": "HS256"},
            {"state": answer["state"], "exp": int(time.time()) + 60},
            self.app.jwt_token,
        )
        self.assert_refused(self.finish(answer, forged), "expired")
        with patch("frigate.api.oidc.time.time", return_value=time.time() + 601):
            self.assert_refused(self.finish(answer), "expired")

    def test_transaction_cookie_is_not_a_session(self):
        self.begin()
        response = self.client.get(
            "/auth", headers={"cookie": f"frigate_token={self.cookie}"}
        )
        self.assertEqual(response.status_code, 401)

    def test_code_works_once(self):
        answer = self.begin()
        self.assert_signed_in(self.finish(answer), "alice", "viewer")
        self.assert_refused(self.finish(answer), "failed")

    def test_error_answers(self):
        answer = self.begin()
        denied = {"state": answer["state"], "error": "access_denied"}
        self.assert_refused(self.finish(denied), "denied")
        self.assert_refused(self.finish({"state": answer["state"]}), "failed")
        self.assert_refused(
            self.finish({**answer, "iss": "https://evil.example.com"}), "failed"
        )

    # ID token

    def test_wrong_claims(self):
        now = int(time.time())
        for claims in (
            {"nonce": "other"},
            {"nonce": None},
            {"aud": "other"},
            {"aud": None},
            {"aud": [CLIENT_ID, "other"]},
            {"azp": "other"},
            {"iss": "https://evil.example.com"},
            {"iss": None},
            {"exp": now - 61},
            {"exp": None},
            {"exp": "9999999999"},
            {"iat": now + 3600},
            {"nbf": now + 3600},
            {"sub": None},
            {"sub": ""},
            {"sub": 1},
        ):
            with self.subTest(claims=claims):
                original = self.provider.claims
                self.provider.claims = {**original, **claims}
                self.assert_refused(self.sign_in(), "failed")
                self.provider.claims = original
        self.assertEqual(self.users(), {"admin"})

    def test_audience_list_with_authorized_party(self):
        self.provider.claims.update(aud=[CLIENT_ID, "other"], azp=CLIENT_ID)
        self.assert_signed_in(self.sign_in(), "alice", "viewer")

    def test_alg_none_and_hs256(self):
        public_key = self.provider.key.as_pem(private=False)
        none = jwt.encode({"alg": "none"}, {}, OctKey.import_key("x"), ["none"])
        header = none.split(".")[0]

        def unsigned(claims):
            return f"{header}.{self.provider.sign(claims).split('.')[1]}."

        def with_public_key(claims):
            return jwt.encode(
                {"alg": "HS256", "kid": "ec1"}, claims, OctKey.import_key(public_key)
            )

        def with_client_secret(claims):
            return jwt.encode(
                {"alg": "HS256", "kid": "ec1"}, claims, OctKey.import_key(CLIENT_SECRET)
            )

        def broken(claims):
            return "not a token"

        for forge in (unsigned, with_public_key, with_client_secret, broken):
            with self.subTest(forge=forge.__name__):
                self.provider.make_token = forge
                self.assert_refused(self.sign_in(), "failed")
        self.assertEqual(self.users(), {"admin"})

    def test_wrong_key_with_known_id_or_embedded(self):
        other = ECKey.generate_key("P-256", {"kid": "ec1"})

        def signed_by_other(claims):
            return jwt.encode({"alg": "ES256", "kid": "ec1"}, claims, other)

        def embedded(claims):
            header = {"alg": "ES256", "jwk": other.as_dict(private=False)}
            return jwt.encode(header, claims, other)

        for forge in (signed_by_other, embedded):
            with self.subTest(forge=forge.__name__):
                self.provider.make_token = forge
                self.assert_refused(self.sign_in(), "failed")

    def test_unknown_key_reads_the_keys_again_but_not_often(self):
        keys = "/oauth2/frigate/keys"
        self.assert_signed_in(self.sign_in(), "alice", "viewer")
        self.provider.key = ECKey.generate_key("P-256", {"kid": "ec2"})

        # the keys were read a moment ago
        self.assert_refused(self.sign_in(), "failed")
        self.assertEqual(self.provider.requests.count(keys), 1)

        provider_cache._tried_at -= 31
        self.assert_refused(self.sign_in(), "failed")
        self.assertEqual(self.provider.requests.count(keys), 2)

        self.provider.published_keys = [self.provider.key]
        self.assert_refused(self.sign_in(), "failed")
        self.assertEqual(self.provider.requests.count(keys), 2)
        provider_cache._tried_at -= 31
        self.assert_signed_in(self.sign_in(), "alice", "viewer")
        self.assertEqual(self.provider.requests.count(keys), 3)

    # discovery

    def assert_unavailable(self):
        provider_cache.clear()
        self.assert_refused(self.client.get("/oidc/login"), "unavailable")

    def test_bad_discovery(self):
        for metadata in (
            {"issuer": "https://evil.example.com"},
            {"token_endpoint": "http://idp.example.com/token"},
            {"jwks_uri": "file:///etc/passwd"},
            {"authorization_endpoint": None},
        ):
            with self.subTest(metadata=metadata):
                self.provider.metadata = metadata
                self.assert_unavailable()

    def test_discovery_redirect_is_not_followed(self):
        self.provider.redirect_discovery_to = f"{self.provider.issuer}/keys"
        self.assert_unavailable()
        self.assertNotIn("/oauth2/frigate/keys", self.provider.requests)

    def test_failed_discovery_is_not_repeated_at_once(self):
        self.provider.metadata = {"issuer": "https://evil.example.com"}
        self.assert_unavailable()
        self.assert_refused(self.client.get("/oidc/login"), "unavailable")
        self.assertEqual(len(self.provider.requests), 1)

    def test_old_copy_is_used_while_another_thread_reads(self):
        self.sign_in()
        provider_cache._read_at -= 3601
        with provider_cache._lock:
            self.assert_signed_in(self.sign_in(), "alice", "viewer")
        provider_cache.clear()
        with provider_cache._lock:
            self.assert_refused(self.client.get("/oidc/login"), "unavailable")

    # users

    def test_no_mapped_group(self):
        for groups in (["other"], [], None, [["admins"]], {"admins": 1}):
            with self.subTest(groups=groups):
                self.provider.claims["groups"] = groups
                self.assert_refused(self.sign_in(), "no_role")
        self.assertEqual(self.users(), {"admin"})

    def test_collision_with_local_user(self):
        password_hash = hash_password("bob-password", iterations=10)
        User.insert(
            username="Bob",
            password_hash=password_hash,
            role="viewer",
            notification_tokens=[],
        ).execute()
        self.provider.claims["groups"] = ["admins"]
        for username in ("Bob", "bob", "admin", "ADMIN", "anonymous", "viewer"):
            with self.subTest(username=username):
                self.provider.claims["preferred_username"] = username
                self.assert_refused(self.sign_in(), "user_conflict")
        self.assertEqual(self.users(), {"admin", "Bob"})
        user = User.get_by_id("Bob")
        self.assertEqual((user.password_hash, user.role), (password_hash, "viewer"))

    def test_collision_with_another_subject(self):
        self.sign_in()
        self.provider.claims["sub"] = "subject-2"
        self.assert_refused(self.sign_in(), "user_conflict")

    def test_linked_user_keeps_the_password(self):
        self.start_app(linked_users={"admin": "subject-1"})
        self.provider.claims["groups"] = ["admins"]
        self.assert_signed_in(self.sign_in(), "admin", "admin")
        self.assertTrue(
            verify_password("admin-password", User.get_by_id("admin").password_hash)
        )

        # nobody else, and never with a lower role
        self.provider.claims.update(sub="subject-2", preferred_username="admin")
        self.assert_refused(self.sign_in(), "user_conflict")
        self.provider.claims.update(sub="subject-1", groups=["cameras"])
        self.assert_refused(self.sign_in(), "no_role")
        self.assertEqual(User.get_by_id("admin").role, "admin")

    def test_linked_user_must_exist_and_be_free(self):
        self.start_app(linked_users={"nobody": "subject-1"})
        self.assert_refused(self.sign_in(), "user_conflict")

        User.insert(
            username="nobody",
            password_hash=subject_marker(self.provider.issuer, "subject-2"),
            role="viewer",
            notification_tokens=[],
        ).execute()
        self.assert_refused(self.sign_in(), "user_conflict")

    def test_bad_usernames(self):
        for username in ("", "..", "a/b", "a\r\nb", "a b", "x" * 65, None, 5, "élan"):
            with self.subTest(username=username):
                self.provider.claims["preferred_username"] = username
                self.assert_refused(self.sign_in(), "bad_username")

    # redirects

    def test_safe_return_path(self):
        for bad in (
            None,
            "",
            "review",
            "https://evil.example.com",
            "//evil.example.com",
            "/\\evil.example.com",
            "/\t/evil.example.com",
            "/\n/evil.example.com",
            "javascript:alert(1)",
            "/" + "a" * 1024,
        ):
            self.assertEqual(safe_return_path(bad), "/", bad)
        self.assertEqual(safe_return_path("/review?id=1#x"), "/review?id=1#x")

    def test_return_path(self):
        self.assert_signed_in(
            self.sign_in(return_to="/review?id=1"), "alice", "viewer", "/review?id=1"
        )
        self.assert_signed_in(
            self.sign_in(return_to="//evil.example.com"), "alice", "viewer"
        )

    def test_base_path(self):
        self.client.headers["x-ingress-path"] = "/nvr"
        answer = self.begin(return_to="/review")
        self.assertIn("path=/nvr/api/oidc/callback", self.cookie_header.lower())
        self.assert_signed_in(self.finish(answer), "alice", "viewer", "/nvr/review")

        self.client.headers["x-ingress-path"] = "//evil.example.com"
        response = self.client.get("/oidc/login")
        self.assert_refused(response, "failed")

    def test_explicit_redirect_uri(self):
        self.start_app(redirect_uri=CALLBACK)
        self.client.headers["x-forwarded-host"] = "evil.example.com"
        self.client.headers["x-ingress-path"] = "/evil"
        answer = self.begin()
        self.assertIn("nvr.example.com", self.authorize)
        self.assertNotIn("evil", self.authorize)
        self.assert_signed_in(self.finish(answer), "alice", "viewer")

    # what is visible

    def test_public_info(self):
        response = self.client.get("/auth/first_time_login")
        self.assertEqual(
            response.json()["oidc"], {"enabled": True, "display_name": "Example ID"}
        )

    def test_config_api_does_not_return_the_settings(self):
        self.start_app(client_secret="secret-in-the-config")
        self.client.headers.update({"remote-user": "admin", "remote-role": "admin"})
        response = self.client.get("/config")
        self.assertEqual(response.status_code, 200)
        self.assertIn("cookie_name", response.json()["auth"])
        self.assertNotIn("oidc", response.json()["auth"])
        self.assertNotIn("secret-in-the-config", response.text)
        config = self.app.frigate_config
        self.assertNotIn("secret-in-the-config", repr(config))
        self.assertNotIn(
            "secret-in-the-config", config.model_dump_json(warnings="none")
        )

    def test_logs_have_no_secrets(self):
        with self.assertLogs(level=logging.DEBUG) as logs:
            answer = self.begin()
            response = self.finish(answer)
            session = response.cookies.get("frigate_token")
            self.provider.make_token = lambda claims: "not.a.token"
            second = self.begin()
            self.finish(second)
        # our own loggers, the HTTP clients of the test log their URLs
        text = "\n".join(
            record.getMessage()
            for record in logs.records
            if record.name.startswith("frigate")
        )
        for hidden in (CLIENT_SECRET, answer["code"], answer["state"], session):
            self.assertNotIn(hidden, text)

    def test_not_available(self):
        for oidc in (
            {"enabled": False},
            {"issuer": None},
            {"issuer": "http://idp.example.com"},
            {"issuer": "https://user:pw@idp.example.com"},
            {"client_id": None},
            {"role_map": {}},
            {"role_map": {"admins": "typo"}},
            {"client_secret": "{FRIGATE_MISSING}"},
            {"redirect_uri": "https://nvr.example.com/other"},
            {"scopes": ["profile"]},
            {"linked_users": {"a": "1", "b": "1"}},
        ):
            with self.subTest(oidc=oidc):
                # wrong settings must not stop Frigate
                self.start_app(**oidc)
                self.assertEqual(self.client.get("/oidc/login").status_code, 404)
                self.assertEqual(self.client.get("/oidc/callback").status_code, 404)
                info = self.client.get("/auth/first_time_login").json()
                self.assertEqual(info["oidc"], {"enabled": False})

    def test_nothing_else_became_public(self):
        for path in ("/users", "/oidc", "/oidc/other", "/oidc/login/x"):
            with self.subTest(path=path):
                self.assertIn(self.client.get(path).status_code, (403, 404))

    def test_rate_limit(self):
        self.addCleanup(setattr, limiter, "enabled", limiter.enabled)
        self.addCleanup(limiter.reset)
        limiter.enabled = True
        rateLimiter.set_limit("2/minute")
        for path in ("/oidc/login", "/oidc/callback"):
            limiter.reset()
            codes = [self.client.get(path).status_code for _ in range(3)]
            self.assertEqual(codes, [303, 303, 429])
