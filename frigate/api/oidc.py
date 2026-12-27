"""Sign-in with an OpenID Connect provider, beside the password login."""

import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
from base64 import urlsafe_b64encode
from datetime import datetime
from typing import Any
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import OctKey
from peewee import DoesNotExist, IntegrityError, fn

from frigate.api.auth import (
    allow_public,
    create_encoded_jwt,
    limiter,
    rateLimiter,
    set_jwt_cookie,
)
from frigate.api.defs.tags import Tags
from frigate.api.oidc_client import (
    OidcError,
    exchange_code,
    oidc_available,
    provider_cache,
    safe_text,
    same_text,
    verify_id_token,
)
from frigate.config import AuthConfig, OidcConfig
from frigate.config.oidc import OIDC_CALLBACK_PATH
from frigate.models import User

logger = logging.getLogger(__name__)

router = APIRouter(tags=[Tags.auth])

TRANSACTION_COOKIE = "frigate_oidc"
TRANSACTION_SECONDS = 600

# Stored in place of the password hash. It is not a hash that verify_password()
# accepts, here or in the stock release, so nobody can sign in with a password.
SUBJECT_MARKER_PREFIX = "!oidc:sha256:"

# "admin" is the built-in account, the other two are the names that /auth gives
# to requests without a user
RESERVED_USERNAMES = {"admin", "anonymous", "viewer"}
USERNAME_RE = re.compile(r"(?!\.+$)[A-Za-z0-9._@-]{1,64}")
BASE_PATH_RE = re.compile(r"(/[A-Za-z0-9._~-]+)*")
HOST_RE = re.compile(r"[A-Za-z0-9.-]+(:[0-9]+)?|\[[0-9A-Fa-f:.]+\](:[0-9]+)?")

_user_lock = threading.Lock()


def log_problems(auth_config: AuthConfig) -> None:
    """Tell at startup why the sign-in is enabled but not offered."""
    if not auth_config.oidc.enabled:
        return
    if not auth_config.enabled:
        logger.error("OIDC sign-in is not available: auth.enabled is false")
    for problem in auth_config.oidc.problems(set(auth_config.roles)):
        logger.error("OIDC sign-in is not available: %s", problem)


def safe_return_path(value: str | None) -> str:
    """Return the value if it is a path on this site, else "/"."""
    if (
        not value
        or len(value) > 1024
        or not value.startswith("/")
        # browsers read "//host" and "/\host" as another site, and drop tabs
        # and newlines before they look
        or value.startswith("//")
        or "\\" in value
        or not value.isascii()
        or not value.isprintable()
    ):
        return "/"
    return value


def get_redirect_uri(request: Request, config: OidcConfig) -> str:
    """Return the callback URL as the browser sees it."""
    if config.redirect_uri:
        return config.redirect_uri

    # these are set by our nginx
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
    base_path = request.headers.get("x-ingress-path", "").rstrip("/")
    if (
        scheme not in ("http", "https")
        or not HOST_RE.fullmatch(host)
        or not BASE_PATH_RE.fullmatch(base_path)
    ):
        raise OidcError("failed", "no redirect URI in this request, set redirect_uri")
    return f"{scheme}://{host}{base_path}{OIDC_CALLBACK_PATH}"


def _site_path(request: Request, config: OidcConfig, path: str) -> str:
    """Put the base path of the callback URL before a path of this site."""
    try:
        callback_path = urlsplit(get_redirect_uri(request, config)).path
    except OidcError:
        return path
    return callback_path.removesuffix(OIDC_CALLBACK_PATH) + path


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(
        location,
        status_code=303,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


def _refusal(request: Request, error: OidcError) -> RedirectResponse:
    logger.warning("OIDC sign-in refused (%s): %s", error.code, error)
    config = request.app.frigate_config.auth.oidc
    login_page = _site_path(request, config, "/login")
    return _redirect(f"{login_page}?{urlencode({'oidc_error': error.code})}")


def _transaction_key(request: Request) -> OctKey:
    """Derive a key, so this cookie and a session can never replace each other."""
    session_key = request.app.jwt_token.raw_value
    return OctKey.import_key(
        hmac.new(session_key, b"frigate oidc transaction", hashlib.sha256).digest()
    )


def _read_transaction(request: Request) -> dict[str, Any]:
    cookie = request.cookies.get(TRANSACTION_COOKIE)
    if not cookie:
        raise OidcError("expired", "no sign-in was started in this browser")
    try:
        claims = jwt.decode(
            cookie, _transaction_key(request), algorithms=["HS256"]
        ).claims
    except (JoseError, ValueError, TypeError):
        raise OidcError("expired", "the sign-in cookie is not ours") from None
    if claims["exp"] <= time.time():
        raise OidcError("expired", "the sign-in took too long")
    return claims


def resolve_oidc_role(auth_config: AuthConfig, claims: dict[str, Any]) -> str:
    """Map the groups to the role with the most access.

    A viewer sees every camera and a custom role only some, so the order is
    admin, viewer, then the custom roles as listed in the config.
    """
    config = auth_config.oidc
    groups = claims.get(config.groups_claim)
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list):
        groups = []

    matched = {
        config.role_map[group]
        for group in groups
        if isinstance(group, str) and group in config.role_map
    }
    for role in ("admin", "viewer", *auth_config.roles):
        if role in matched and role in auth_config.roles:
            return role

    raise OidcError(
        "no_role", f"subject {safe_text(claims['sub'])} is in no group of role_map"
    )


def subject_marker(issuer: str, subject: str) -> str:
    """Return the value that binds a user row to one account of one provider."""
    digest = hashlib.sha256(f"{issuer}\0{subject}".encode())
    return SUBJECT_MARKER_PREFIX + digest.hexdigest()


def _find_linked_user(config: OidcConfig, subject: str, marker: str) -> User | None:
    """Find the local user that the config gives to this subject."""
    username = next(
        (name for name, linked in config.linked_users.items() if linked == subject),
        None,
    )
    if username is None:
        return None

    try:
        user: User = User.get_by_id(username)
    except DoesNotExist:
        raise OidcError(
            "user_conflict", f"linked user {safe_text(username)} does not exist"
        ) from None
    if user.password_hash.startswith(SUBJECT_MARKER_PREFIX) and (
        user.password_hash != marker
    ):
        raise OidcError(
            "user_conflict",
            f"linked user {safe_text(username)} belongs to another subject",
        )
    return user


def _create_user(config: OidcConfig, claims: dict[str, Any], marker: str, role: str):
    username = claims.get(config.username_claim)
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise OidcError(
            "bad_username",
            f"claim {config.username_claim} is {safe_text(username)}, a username has "
            "1 to 64 letters, digits, dots, underscores, hyphens or at signs",
        )

    # also refuse names that differ in case only, they are easy to mistake
    taken = User.select().where(fn.LOWER(User.username) == username.lower()).exists()
    if taken or username.lower() in RESERVED_USERNAMES:
        raise OidcError(
            "user_conflict",
            f"username {username} is taken by another user. If it is the same person, "
            f"add it to auth.oidc.linked_users with {safe_text(claims['sub'])}",
        )

    try:
        User.insert(
            {
                User.username: username,
                User.password_hash: marker,
                # ends sessions of a deleted user who had the same name
                User.password_changed_at: datetime.now(),
                User.role: role,
                User.notification_tokens: [],
            }
        ).execute()
    except IntegrityError:
        raise OidcError("user_conflict", f"username {username} is taken") from None
    return username


def sign_in_user(
    request: Request, config: OidcConfig, claims: dict[str, Any], role: str
) -> str:
    """Find or create the Frigate user of an ID token and store its role.

    Users are found by issuer and subject. The username of the provider is only
    used to name a new row, because people can change it.
    """
    marker = subject_marker(claims["iss"], claims["sub"])

    with _user_lock:
        user = _find_linked_user(config, claims["sub"], marker)
        if user is None:
            user = User.get_or_none(User.password_hash == marker)

        if user is None:
            username = _create_user(config, claims, marker, role)
            logger.info("Created user %s for an OIDC sign-in", username)
        else:
            username = user.username
            if user.role == role:
                return username
            if username == "admin":
                raise OidcError(
                    "no_role", "the built-in admin user needs a group with role admin"
                )
            # The date makes /auth refuse to extend sessions that were issued
            # before now, they still hold the old role.
            User.update(
                {User.role: role, User.password_changed_at: datetime.now()}
            ).where(User.username == username).execute()
            logger.info("Role of user %s is now %s", username, role)

    request.app.config_publisher.publisher.publish("config/auth", None)
    return username


def _not_available(request: Request) -> JSONResponse | None:
    if oidc_available(request.app.frigate_config.auth):
        return None
    return JSONResponse(
        content={"message": "OpenID Connect sign-in is not available"}, status_code=404
    )


@router.get(
    "/oidc/login", dependencies=[Depends(allow_public())], include_in_schema=False
)
@limiter.limit(limit_value=rateLimiter.get_limit)
def oidc_login(request: Request, return_to: str | None = None):
    """Send the browser to the provider."""
    if (response := _not_available(request)) is not None:
        return response

    config = request.app.frigate_config.auth.oidc
    try:
        redirect_uri = get_redirect_uri(request, config)
        provider = provider_cache.get(config.issuer)
    except OidcError as e:
        return _refusal(request, e)

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    transaction = jwt.encode(
        {"alg": "HS256"},
        {
            "exp": int(time.time()) + TRANSACTION_SECONDS,
            "issuer": config.issuer,
            "nonce": nonce,
            "redirect_uri": redirect_uri,
            "return_to": safe_return_path(return_to),
            "state": state,
            "verifier": verifier,
        },
        _transaction_key(request),
    )
    query = urlencode(
        {
            "response_type": "code",
            "client_id": config.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(config.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge.rstrip(b"=").decode(),
            "code_challenge_method": "S256",
        }
    )
    separator = "&" if "?" in provider.authorization_endpoint else "?"

    response = _redirect(f"{provider.authorization_endpoint}{separator}{query}")
    response.set_cookie(
        TRANSACTION_COOKIE,
        transaction,
        max_age=TRANSACTION_SECONDS,
        path=urlsplit(redirect_uri).path,
        secure=redirect_uri.startswith("https:"),
        httponly=True,
        samesite="lax",
    )
    return response


def _complete_sign_in(request: Request, params: dict[str, str | None]):
    auth_config: AuthConfig = request.app.frigate_config.auth
    config = auth_config.oidc

    transaction = _read_transaction(request)
    if not same_text(params["state"], transaction["state"]):
        raise OidcError("expired", "wrong state")
    # RFC 9207, and a provider that was changed during the sign-in
    if params["iss"] not in (None, config.issuer) or (
        transaction["issuer"] != config.issuer
    ):
        raise OidcError("failed", "the answer is from another issuer")
    if params["error"]:
        raise OidcError("denied", f"the provider answered {safe_text(params['error'])}")
    if not params["code"]:
        raise OidcError("failed", "no code in the answer")

    provider = provider_cache.get(config.issuer)
    id_token = exchange_code(
        config,
        provider,
        params["code"],
        transaction["redirect_uri"],
        transaction["verifier"],
    )
    claims = verify_id_token(config, provider, id_token, transaction["nonce"])
    role = resolve_oidc_role(auth_config, claims)
    username = sign_in_user(request, config, claims, role)

    # from here on the same as a login with a password
    encoded_jwt = create_encoded_jwt(
        username,
        role,
        int(time.time()) + auth_config.session_length,
        request.app.jwt_token,
    )
    response = _redirect(_site_path(request, config, transaction["return_to"]))
    set_jwt_cookie(
        response,
        auth_config.cookie_name,
        encoded_jwt,
        auth_config.session_length,
        auth_config.cookie_secure,
    )
    return response


@router.get(
    "/oidc/callback", dependencies=[Depends(allow_public())], include_in_schema=False
)
@limiter.limit(limit_value=rateLimiter.get_limit)
def oidc_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    iss: str | None = None,
):
    """Finish the sign-in with the answer of the provider."""
    if (response := _not_available(request)) is not None:
        return response

    try:
        response = _complete_sign_in(
            request, {"code": code, "state": state, "error": error, "iss": iss}
        )
    except OidcError as e:
        response = _refusal(request, e)

    # one attempt per started sign-in
    config = request.app.frigate_config.auth.oidc
    response.delete_cookie(
        TRANSACTION_COOKIE, path=_site_path(request, config, OIDC_CALLBACK_PATH)
    )
    return response
