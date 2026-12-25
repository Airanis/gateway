"""Who is calling: an OIDC token (apps), a session of the web app (sessions.py: the token it stands for), or a browser
session checked by the reverse proxy.

The result is an Identity whose user id is the same on both paths: <user_id_prefix><username>. The profile comes
from the verified groups only (never from a display name or an email address): admin, then child, else user.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from typing import Any, Protocol

import jwt
from fastapi import HTTPException, Request

from .access import Access
from .config import Config
from .texts import T

SESSION_TOKEN, SESSION_ERROR = "airanis.session_token", "airanis.session_error"     # left in the request by sessions.py


@dataclass
class Identity:
    user_id: str
    username: str
    name: str
    profile: str
    groups: list[str] = field(default_factory=list)
    via: str = "oidc"                                # "oidc" or "forward_auth"


class KeySource(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> Any: ...


def header_text(value: str) -> str:
    """HTTP headers arrive as latin-1; proxies forward UTF-8 display names."""
    try:
        return value.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value


class Authenticator:
    def __init__(self, cfg: Config, keys: KeySource | None = None, access: Access | None = None):
        self.cfg = cfg
        self.access = access or Access("")
        oidc = cfg.oidc
        if keys is None and oidc.issuer:
            keys = jwt.PyJWKClient(oidc.jwks_url or f"{oidc.issuer.rstrip('/')}/jwks.json",
                                   cache_jwk_set=True, lifespan=300)
        self.keys = keys
        # Never accept "none" or a symmetric algorithm with a public key (algorithm confusion).
        self.algorithms = [a for a in oidc.algorithms if a.upper().startswith(("RS", "ES", "PS", "ED"))]

    def __call__(self, request: Request) -> Identity:
        fa = self.cfg.forward_auth
        forwarded = request.headers.get(fa.user_header, "").strip() if fa.enabled else ""
        if forwarded:
            sent = request.headers.get(fa.secret_header, "")
            if (fa.secret and hmac.compare_digest(sent.encode(), fa.secret.encode())
                    and not request.headers.get("authorization")):
                groups = [g.strip() for g in request.headers.get(fa.groups_header, "").split(",") if g.strip()]
                name = header_text(request.headers.get(fa.name_header, "").strip()) or forwarded
                # The proxy's access policy has already required a second factor where needed.
                return self._identity(forwarded, name, groups, amr=None, via="forward_auth")
        return self._from_token(request)

    def _from_token(self, request: Request) -> Identity:
        value = request.headers.get("authorization", "")
        if not value and SESSION_ERROR in request.scope:
            raise HTTPException(*request.scope[SESSION_ERROR])
        if not value and request.scope.get(SESSION_TOKEN):
            return self.from_token(request.scope[SESSION_TOKEN])
        if not value.lower().startswith("bearer "):
            raise HTTPException(401, T("auth.required"))
        return self.from_token(value[7:].strip())

    def from_token(self, token: str) -> Identity:
        if not self.keys or not self.cfg.oidc.issuer:
            raise HTTPException(401, T("auth.required"))
        oidc = self.cfg.oidc
        try:
            if jwt.get_unverified_header(token).get("alg") not in self.algorithms:
                raise ValueError("unexpected algorithm")
            key = self.keys.get_signing_key_from_jwt(token).key
            claims = jwt.decode(token, key, algorithms=self.algorithms, issuer=oidc.issuer,
                                audience=oidc.audiences or None,
                                options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": bool(oidc.audiences)})
        except Exception as exc:
            raise HTTPException(401, T("auth.invalid_token")) from exc
        username = str(claims.get(oidc.username_claim) or claims["sub"])
        name = str(claims.get(oidc.name_claim) or username)
        groups = claims.get(oidc.groups_claim) or []
        if isinstance(groups, str):
            groups = [g.strip() for g in groups.split(",") if g.strip()]
        return self._identity(username, name, [str(g) for g in groups], amr=claims.get("amr", None), via="oidc",
                              has_amr="amr" in claims)

    def _identity(self, username: str, name: str, groups: list[str], *, amr: Any, via: str,
                  has_amr: bool = False) -> Identity:
        rules = self.cfg.profiles
        if set(groups) & set(rules.denied_groups):
            raise HTTPException(403, T("auth.denied"))
        if not self.access.allows(self.cfg.user_id_prefix + username):
            raise HTTPException(403, T("auth.cut"))
        if set(groups) & set(rules.admin_groups):
            profile = "admin"
        elif set(groups) & set(rules.child_groups):
            profile = "child"
        else:
            profile = "user"
        if profile == "admin" and via == "oidc" and rules.admin_mfa and not set(groups) & set(rules.mfa_exempt_groups):
            # A refreshed token keeps the methods of the original sign-in: one obtained with a password alone is
            # refused, and so is a token that does not say.
            methods = amr if isinstance(amr, list) else ([amr] if amr else [])
            if not has_amr or not set(map(str, methods)) & set(rules.mfa_methods):
                raise HTTPException(401, T("auth.mfa_required"))
        return Identity(user_id=self.cfg.user_id_prefix + username, username=username, name=name,
                        profile=profile, groups=groups, via=via)
