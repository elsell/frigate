"""OpenID Connect provider client: discovery, code exchange, ID token checks."""

import json
import logging
import math
import threading
import time
from dataclasses import dataclass, field
from secrets import compare_digest
from typing import Any
from urllib.parse import quote_plus

import requests
from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, RSAKey
from joserfc.jws import JWSRegistry

from frigate.config import AuthConfig, OidcConfig
from frigate.config.oidc import is_trusted_transport

logger = logging.getLogger(__name__)

# (connect, read) of one request, and a limit checked while the answer arrives
HTTP_TIMEOUT = (5, 10)
HTTP_DEADLINE_SECONDS = 15
MAX_RESPONSE_BYTES = 1024 * 1024
# the API's thread pool is shared, so a slow provider may only hold a few threads
MAX_CODE_EXCHANGES = 4
PROVIDER_TTL_SECONDS = 3600
# also limits how often an unknown key ID makes us read the keys again
PROVIDER_RETRY_SECONDS = 30
CLOCK_LEEWAY_SECONDS = 60

# algorithm -> required key type and curve
ALLOWED_ALGORITHMS = {"ES256": ("EC", "P-256"), "RS256": ("RSA", None)}


class OidcError(Exception):
    """A refused sign-in.

    The code is shown to the visitor, the message is for the log only and must
    not contain tokens, codes or secrets.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def safe_text(value: Any) -> str:
    """Make a value from outside fit for one log line."""
    return ascii(value)[:200]


def same_text(left: Any, right: Any) -> bool:
    """Compare in constant time. Anything but two strings is a mismatch."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return compare_digest(
        left.encode("utf-8", "replace"), right.encode("utf-8", "replace")
    )


def oidc_available(auth_config: AuthConfig) -> bool:
    """Whether the sign-in is turned on and its configuration is complete."""
    return (
        auth_config.enabled
        and auth_config.oidc.enabled
        and not auth_config.oidc.problems(set(auth_config.roles))
    )


def public_oidc_info(auth_config: AuthConfig) -> dict[str, Any]:
    """Return the only OIDC settings that visitors without a session may see."""
    if not oidc_available(auth_config):
        return {"enabled": False}
    return {"enabled": True, "display_name": auth_config.oidc.display_name[:64]}


def request_json(method: str, url: str, **kwargs: Any) -> dict[str, Any]:
    """Call the provider. Redirects are never followed."""
    deadline = time.monotonic() + HTTP_DEADLINE_SECONDS
    body = bytearray()

    try:
        with requests.request(
            method,
            url,
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
            stream=True,
            **kwargs,
        ) as response:
            status = response.status_code
            if status == 200:
                for chunk in response.iter_content(16384):
                    body += chunk
                    if len(body) > MAX_RESPONSE_BYTES or time.monotonic() > deadline:
                        raise OidcError(
                            "unavailable", f"answer of {url} is too long or too slow"
                        )
    except requests.RequestException as e:
        raise OidcError("unavailable", f"{url} failed: {type(e).__name__}") from None

    if status != 200:
        raise OidcError("unavailable", f"{url} answered with status {status}")

    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None

    if not isinstance(data, dict):
        raise OidcError("unavailable", f"{url} did not answer with a JSON object")
    return data


@dataclass(frozen=True)
class Provider:
    """What we know of the provider. Replaced as a whole, never changed."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    keys: list[dict[str, Any]] = field(repr=False)


class ProviderCache:
    """Keeps the discovery document and the signing keys of one issuer.

    The public routes run in the API's shared thread pool, so a slow provider
    must not collect waiting threads: only one thread reads from the provider,
    the others are refused right away when there is nothing cached.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.clear()

    def clear(self) -> None:
        self._provider: Provider | None = None
        self._read_at = -math.inf
        self._tried_issuer: str | None = None
        self._tried_at = -math.inf

    def get(self, issuer: str, *, newer_than: Provider | None = None) -> Provider:
        """Return the provider, read again when it is old or equals newer_than."""
        provider = self._cached(issuer)
        if provider is not None and provider is not newer_than:
            return provider

        if not self._lock.acquire(blocking=False):
            # an old copy is good enough while another thread reads the new one
            stale = self._provider
            if newer_than is None and stale is not None and stale.issuer == issuer:
                return stale
            raise OidcError("unavailable", "the provider is being read already")
        try:
            provider = self._cached(issuer)
            if provider is not None and provider is not newer_than:
                return provider

            now = time.monotonic()
            if (
                self._tried_issuer == issuer
                and now - self._tried_at < PROVIDER_RETRY_SECONDS
            ):
                raise OidcError("unavailable", "the provider was read a moment ago")

            self._tried_issuer = issuer
            self._tried_at = now
            provider = self._read(issuer)
            self._read_at = now
            self._provider = provider
            return provider
        finally:
            self._lock.release()

    def _cached(self, issuer: str) -> Provider | None:
        provider = self._provider
        if (
            provider is None
            or provider.issuer != issuer
            or time.monotonic() - self._read_at > PROVIDER_TTL_SECONDS
        ):
            return None
        return provider

    @staticmethod
    def _read(issuer: str) -> Provider:
        metadata = request_json(
            "GET", f"{issuer.rstrip('/')}/.well-known/openid-configuration"
        )
        if metadata.get("issuer") != issuer:
            raise OidcError(
                "unavailable",
                f"the provider reports the issuer {safe_text(metadata.get('issuer'))}, "
                "auth.oidc.issuer must be exactly the same",
            )

        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            url = metadata.get(name)
            if not isinstance(url, str) or not is_trusted_transport(url):
                raise OidcError("unavailable", f"the provider has no https {name}")

        keys = request_json("GET", metadata["jwks_uri"]).get("keys")
        if not isinstance(keys, list):
            raise OidcError("unavailable", "the provider has no key set")

        return Provider(
            issuer=issuer,
            authorization_endpoint=metadata["authorization_endpoint"],
            token_endpoint=metadata["token_endpoint"],
            keys=[key for key in keys if isinstance(key, dict)],
        )


provider_cache = ProviderCache()
_exchange_slots = threading.BoundedSemaphore(MAX_CODE_EXCHANGES)


def exchange_code(
    config: OidcConfig,
    provider: Provider,
    code: str,
    redirect_uri: str,
    code_verifier: str,
) -> str:
    """Exchange the authorization code for the raw ID token."""
    if not _exchange_slots.acquire(blocking=False):
        raise OidcError("unavailable", "too many sign-ins at the same time")
    try:
        answer = request_json(
            "POST",
            provider.token_endpoint,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
            # RFC 6749 section 2.3.1: both are form encoded first
            auth=(
                quote_plus(config.client_id or ""),
                quote_plus(config.get_client_secret() or ""),
            ),
            headers={"Accept": "application/json"},
        )
    except OidcError as e:
        raise OidcError("failed", f"code exchange: {e}") from None
    finally:
        _exchange_slots.release()

    id_token = answer.get("id_token")
    if not isinstance(id_token, str):
        raise OidcError("failed", "the provider did not return an ID token")
    return id_token


def _find_key(keys: list[dict[str, Any]], kid: Any, alg: str) -> ECKey | RSAKey | None:
    key_type, curve = ALLOWED_ALGORITHMS[alg]
    fitting = [
        key
        for key in keys
        if key.get("kty") == key_type
        and key.get("crv") == curve
        and key.get("use", "sig") == "sig"
        and key.get("alg", alg) == alg
        and (kid is None or key.get("kid") == kid)
    ]
    # without a key ID there must be no doubt about which key is meant
    if len(fitting) != 1:
        return None

    try:
        if key_type == "EC":
            return ECKey.import_key(fitting[0])
        rsa_key = RSAKey.import_key(fitting[0])
        return rsa_key if rsa_key.raw_value.key_size >= 2048 else None
    except (JoseError, ValueError, TypeError, KeyError):
        return None


def _is_time(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def verify_id_token(
    config: OidcConfig, provider: Provider, id_token: str, nonce: str
) -> dict[str, Any]:
    """Check signature and claims of an ID token and return its claims."""

    def refuse(reason: str) -> OidcError:
        return OidcError("failed", f"ID token refused: {reason}")

    # The header is only used to choose between our own allowed algorithms and
    # keys of the provider. A key inside the header is never looked at.
    try:
        header = jws.extract_compact(id_token.encode()).headers()
    except (JoseError, ValueError, TypeError, AttributeError, RecursionError):
        raise refuse("not a signed token") from None

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALLOWED_ALGORITHMS:
        raise refuse(f"algorithm {safe_text(alg)} is not allowed")
    if "crit" in header:
        raise refuse("it has critical headers")

    kid = header.get("kid")
    key = _find_key(provider.keys, kid, alg)
    if key is None:
        try:
            provider = provider_cache.get(provider.issuer, newer_than=provider)
        except OidcError as e:
            raise refuse(f"unknown key {safe_text(kid)}, {e}") from None
        key = _find_key(provider.keys, kid, alg)
    if key is None:
        raise refuse(f"unknown key {safe_text(kid)}")

    try:
        # not strict: providers may add header fields that joserfc does not know
        registry = JWSRegistry(algorithms=[alg], strict_check_header=False)
        payload = jws.deserialize_compact(id_token, key, registry=registry).payload
        claims = json.loads(payload)
    except (JoseError, ValueError, TypeError, RecursionError):
        raise refuse("wrong signature or content") from None
    if not isinstance(claims, dict):
        raise refuse("the claims are not an object")

    if claims.get("iss") != provider.issuer:
        raise refuse("wrong issuer")

    audience = claims.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    if config.client_id not in audiences:
        raise refuse("wrong audience")
    if (len(audiences) > 1 or "azp" in claims) and claims.get(
        "azp"
    ) != config.client_id:
        raise refuse("wrong authorized party")

    now = time.time()
    expires, issued = claims.get("exp"), claims.get("iat")
    if not _is_time(expires) or expires <= now - CLOCK_LEEWAY_SECONDS:
        raise refuse("expired")
    if not _is_time(issued) or issued > now + CLOCK_LEEWAY_SECONDS:
        raise refuse("wrong issue time")
    not_before = claims.get("nbf", 0)
    if not _is_time(not_before) or not_before > now + CLOCK_LEEWAY_SECONDS:
        raise refuse("not valid yet")

    if not same_text(claims.get("nonce"), nonce):
        raise refuse("wrong nonce")

    subject = claims.get("sub")
    if (
        not isinstance(subject, str)
        or not 0 < len(subject) <= 255
        or not subject.isascii()
    ):
        raise refuse("no subject")

    return claims
