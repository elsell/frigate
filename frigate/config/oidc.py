"""Configuration of the native OpenID Connect sign-in."""

import re
from typing import Any
from urllib.parse import urlsplit

from pydantic import Field, field_validator

from .base import FrigateBaseModel
from .env import FRIGATE_ENV_VARS, substitute_frigate_vars

__all__ = ["OidcConfig"]

OIDC_CLIENT_SECRET_ENV_VAR = "FRIGATE_OIDC_CLIENT_SECRET"
OIDC_CALLBACK_PATH = "/api/oidc/callback"

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SCOPE_RE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_CALLBACK_PATH_RE = re.compile(r"(/[A-Za-z0-9._~-]+)*" + re.escape(OIDC_CALLBACK_PATH))


def is_trusted_transport(url: str) -> bool:
    """Whether a provider URL is https, or plain http to this same machine."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False

    if not host or parts.username is not None or parts.password is not None:
        return False

    return parts.scheme == "https" or (
        parts.scheme == "http" and host in _LOOPBACK_HOSTS
    )


def _is_callback_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False

    return (
        parts.scheme in ("http", "https")
        and bool(host)
        and parts.username is None
        and "?" not in url
        and "#" not in url
        and _CALLBACK_PATH_RE.fullmatch(parts.path) is not None
    )


class OidcConfig(FrigateBaseModel):
    """Settings under auth.oidc.

    Wrong values do not fail validation but are returned by problems(), which
    turns off this sign-in only. A failed validation would stop the cameras, and
    even safe mode, because that also loads the auth section.
    """

    enabled: bool = Field(
        default=False,
        title="Enable OpenID Connect sign-in",
        description="Offer sign-in with an OpenID Connect provider beside the password login.",
    )
    issuer: str | None = Field(
        default=None,
        title="Issuer",
        description="Issuer URL of the provider, exactly as the provider reports it. The discovery document is read from below this URL.",
    )
    client_id: str | None = Field(
        default=None,
        title="Client ID",
        description="Client ID registered with the provider.",
    )
    client_secret: str | None = Field(
        default=None,
        repr=False,
        exclude=True,
        title="Client secret",
        description="Client secret. Leave it out to use the FRIGATE_OIDC_CLIENT_SECRET environment variable or docker secret.",
    )
    scopes: list[str] = Field(
        default=["openid", "profile", "groups"],
        title="Scopes",
        description="Scopes requested from the provider.",
    )
    display_name: str = Field(
        default="OpenID Connect",
        title="Display name",
        description="Name of the provider shown on the login button.",
    )
    redirect_uri: str | None = Field(
        default=None,
        title="Redirect URI",
        description="Full callback URL registered with the provider. Built from the request when it is not set.",
    )
    username_claim: str = Field(
        default="preferred_username",
        title="Username claim",
        description="ID token claim holding the username for a new Frigate user.",
    )
    groups_claim: str = Field(
        default="groups",
        title="Groups claim",
        description="ID token claim holding the groups of the user.",
    )
    role_map: dict[str, str] = Field(
        default_factory=dict,
        title="Role mapping",
        description="Map provider group names to Frigate roles. A user without a mapped group is refused.",
    )
    linked_users: dict[str, str] = Field(
        default_factory=dict,
        title="Linked users",
        description="Map existing Frigate usernames that have a password to the subject (sub) that may sign in as them.",
    )

    @field_validator("client_secret", mode="before")
    @classmethod
    def accept_numeric_secret(cls, v: Any) -> Any:
        # a type error would print the value in the log
        return str(v) if isinstance(v, (int, float)) else v

    def get_client_secret(self) -> str | None:
        """Resolve the secret when it is used, so the config never holds it.

        Raises KeyError or ValueError when a {FRIGATE_...} placeholder is wrong.
        """
        if self.client_secret:
            return substitute_frigate_vars(self.client_secret) or None
        return FRIGATE_ENV_VARS.get(OIDC_CLIENT_SECRET_ENV_VAR) or None

    def problems(self, roles: set[str]) -> list[str]:
        """Return why this sign-in cannot be offered. Never includes the secret."""
        found = [
            f"auth.oidc.{name} is not set"
            for name in ("issuer", "client_id", "role_map")
            if not getattr(self, name)
        ]

        if self.issuer and (
            not is_trusted_transport(self.issuer)
            or "?" in self.issuer
            or "#" in self.issuer
        ):
            found.append("auth.oidc.issuer must be an https URL without a query")
        if self.redirect_uri and not _is_callback_url(self.redirect_uri):
            found.append(
                f"auth.oidc.redirect_uri must be a full URL ending in {OIDC_CALLBACK_PATH}"
            )
        if "openid" not in self.scopes or any(
            not _SCOPE_RE.fullmatch(scope) for scope in self.scopes
        ):
            found.append("auth.oidc.scopes must be single scope names with openid")

        try:
            if self.get_client_secret() is None:
                found.append(f"no client secret, set {OIDC_CLIENT_SECRET_ENV_VAR}")
        except (KeyError, ValueError):
            found.append("auth.oidc.client_secret has an unknown or wrong placeholder")

        unknown = sorted(set(self.role_map.values()) - roles)
        if unknown:
            found.append(f"auth.oidc.role_map has unknown roles: {', '.join(unknown)}")

        if len(set(self.linked_users.values())) != len(self.linked_users):
            found.append("auth.oidc.linked_users has the same subject twice")

        return found
