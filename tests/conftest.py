import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from airanis_gateway.app import create_app
from airanis_gateway.config import Config, ForwardAuthConfig, OidcConfig, ProfileRules, Route

ISSUER = "https://auth.example.org"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SECRET = "s" * 32


class Keys:
    def get_signing_key_from_jwt(self, token):
        return type("K", (), {"key": KEY.public_key()})()


def token(sub="alice", groups=(), aud="app", amr=("pwd",), key=KEY, alg="RS256", **extra):
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": "opaque-" + sub, "aud": aud, "iat": now, "exp": now + 300,
              "preferred_username": sub, "name": sub.title(), "groups": list(groups), **extra}
    if amr is not None:
        claims["amr"] = list(amr)
    return "Bearer " + jwt.encode(claims, key, algorithm=alg)


def echo(request: httpx.Request) -> httpx.Response:
    """Upstream that answers with what it received."""
    return httpx.Response(200, json={"url": str(request.url), "method": request.method,
                                     "headers": {k.lower(): v for k, v in request.headers.items()},
                                     "body": request.content.decode() or None})


@pytest.fixture
def gw(tmp_path):
    (tmp_path / "index.html").write_text("<h1>app</h1>")
    cfg = Config(
        user_id_prefix="authelia:",
        oidc=OidcConfig(issuer=ISSUER, audiences=["app"]),
        forward_auth=ForwardAuthConfig(enabled=True, secret=SECRET),
        profiles=ProfileRules(admin_groups=["admins", "testers"], child_groups=["kids"], mfa_exempt_groups=["testers"],
                              denied_groups=["guests"]),
        routes=[Route("harness", "/api/harness", "http://harness", token="h-token",
                      profiles=["admin", "user", "child"], child_allow=[r"^/chat$"], scope_memories=True),
                Route("memory", "/api/memory", "http://memory", token="m-token", profiles=["admin", "user"],
                      allow=[r"^/memories/[^/]+(/.*)?$"], scope_memories=True),
                Route("public", "/api/public", "http://public", anonymous=True, profiles=["admin", "user", "child"])],
        static_dir=str(tmp_path), max_body_bytes=1000, shared_memory_groups=["family"])
    cfg.routes.sort(key=lambda r: len(r.prefix), reverse=True)
    return TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(echo)))


def seen(response):
    assert response.status_code == 200, response.text
    return response.json()
