import httpx
import pytest
from fastapi import APIRouter, Request
from fastapi.testclient import TestClient

from airanis_gateway.app import create_app
from airanis_gateway.config import Config, OidcConfig, ProfileRules, Route
from airanis_gateway.extensions import Extension

from conftest import ISSUER, Keys, echo, token


class Hello(Extension):
    name = "hello"
    prefix = "/api/hello"
    profiles = ("admin", "user")

    def setup(self, host):
        self.host = host
        self.greeting = host.config.get("greeting", "Hello")
        self.router = APIRouter()

        @self.router.get("/")
        async def hello(request: Request):
            who = self.who(request)
            return {"text": f"{self.greeting}, {who.name}", "profile": who.profile}

        @self.router.get("/store")
        async def store(request: Request):
            r = await host.call("store", "GET", "/miniapps", self.who(request))
            return r.json()


class Ping(Extension):
    name = "ping"
    prefix = "/api/ping"
    anonymous = True

    def setup(self, host):
        self.router = APIRouter()

        @self.router.get("/")
        async def ping(request: Request):
            return {"who": self.who(request)}


def make(**ext):
    cfg = Config(oidc=OidcConfig(issuer=ISSUER, audiences=["app"]), user_id_prefix="authelia:",
                 profiles=ProfileRules(child_groups=["kids"]),
                 routes=[Route("store", "/api/store", "http://store", token="s-token", profiles=["admin", "user", "child"])],
                 extension_settings={"hello": {"greeting": "Bonjour"}})
    return TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(echo), extensions=ext))


def test_extension_gets_the_identity_and_its_settings():
    gw = make(hello=Hello())
    r = gw.get("/api/hello/", headers={"Authorization": token("alice")})
    assert r.status_code == 200 and r.json() == {"text": "Bonjour, Alice", "profile": "user"}


def test_extension_refuses_unsigned_and_other_profiles():
    gw = make(hello=Hello())
    assert gw.get("/api/hello/").status_code == 401
    assert gw.get("/api/hello/", headers={"Authorization": token("kid", groups=["kids"])}).status_code == 403


def test_extension_calls_a_service_with_its_token_and_the_identity():
    gw = make(hello=Hello())
    seen = gw.get("/api/hello/store", headers={"Authorization": token("alice")}).json()
    assert seen["url"] == "http://store/miniapps"
    assert seen["headers"]["authorization"] == "Bearer s-token"
    assert seen["headers"]["x-airanis-user"] == "authelia:alice"


def test_anonymous_extension_and_relay_still_work():
    gw = make(ping=Ping())
    assert gw.get("/api/ping/").json() == {"who": None}
    assert gw.get("/api/store/x", headers={"Authorization": token("alice")}).json()["url"] == "http://store/x"


def test_prefix_colliding_with_a_route_is_refused():
    class Bad(Hello):
        name = "bad"
        prefix = "/api/store/more"
    with pytest.raises(ValueError):
        make(bad=Bad())
