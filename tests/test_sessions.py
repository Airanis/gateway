"""The web app's sessions: tokens stay in the gateway, the browser holds a cookie only."""
import re
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from conftest import ISSUER, KEY, Keys, echo, token
from fastapi.testclient import TestClient

from airanis_gateway import config
from airanis_gateway.app import create_app
from airanis_gateway.config import Config, OidcConfig, ProfileRules, Route, WebSessionConfig

SITE = "https://app.example.org"
APP = {"Origin": SITE, "Sec-Fetch-Site": "same-origin"}
COOKIE = "__Host-airanis-session"


class Provider:
    def __init__(self):
        self.forms, self.nonce, self.lasts, self.sub, self.groups, self.amr = [], "", 300, "alice", [], ("pwd",)
        self.refresh, self.answer, self.key = "r0", None, KEY

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host != "auth.example.org":
            return echo(request)
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                                             "token_endpoint": ISSUER + "/token", "revocation_endpoint": ISSUER + "/revoke"})
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        self.forms.append((request.url.path, form))
        if request.url.path == "/revoke":
            return httpx.Response(200)
        if self.answer is not None:
            return self.answer
        if form["grant_type"] == "refresh_token":
            if form["refresh_token"] != self.refresh:                       # an old one comes back
                return httpx.Response(400, json={"error": "invalid_grant"})
            self.refresh += "+"
        extra = {"nonce": self.nonce, "exp": int(time.time()) + self.lasts}
        return httpx.Response(200, json={"refresh_token": self.refresh, "id_token": token(
            self.sub, self.groups, aud="airanis-web", amr=self.amr, key=self.key, **extra).removeprefix("Bearer ")})


@pytest.fixture
def provider():
    return Provider()


def gateway(provider, tmp_path, **more):
    cfg = Config(oidc=OidcConfig(issuer=ISSUER, audiences=["app", "airanis-web"]), profiles=ProfileRules(),
                 web_session=WebSessionConfig(url=SITE + "/", file=str(tmp_path / "s.sqlite3"), **more),
                 routes=[Route("harness", "/api/harness", "http://harness", token="h-token")])
    return TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(provider)), base_url=SITE)


@pytest.fixture
def web(provider, tmp_path):
    return gateway(provider, tmp_path)


def sign_in(web, provider):
    q = parse_qs(urlsplit(web.post("/auth/session/start", headers=APP).json()["url"]).query)
    provider.nonce = q["nonce"][0]
    return web.post("/auth/session", headers=APP, json={"code": "c", "state": q["state"][0]})


def test_sign_in_use_and_sign_out(web, provider):
    assert web.get("/auth/session").json() == {"signed_in": False}
    r = sign_in(web, provider)
    assert r.json() == {"signed_in": True, "user": {"username": "alice", "name": "Alice", "profile": "user", "groups": []}}
    cookie = next(c for c in r.headers.get_list("set-cookie") if c.startswith(COOKIE))
    for flag in ("HttpOnly", "Secure", "SameSite=strict", "Path=/"):
        assert flag in cookie
    assert "Domain" not in cookie and "ey" not in r.text                    # no token reaches the page
    form = provider.forms[0][1]
    assert form["redirect_uri"] == SITE + "/" and len(form["code_verifier"]) >= 43 and form["client_id"] == "airanis-web"
    sent = web.post("/api/harness/chat", headers=APP, json={}).json()["headers"]
    assert sent["x-airanis-user"] == "alice" and sent["authorization"] == "Bearer h-token" and "cookie" not in sent
    old = web.cookies[COOKIE]
    assert web.delete("/auth/session", headers=APP).json() == {"signed_in": False}
    assert provider.forms[-1] == ("/revoke", {"client_id": "airanis-web", "token": "r0", "token_type_hint": "refresh_token"})
    assert web.get("/api/harness/x", headers={"Cookie": f"{COOKIE}={old}"}).status_code == 401


@pytest.mark.parametrize("headers", [{"Origin": "https://pages.example.org", "Sec-Fetch-Site": "same-site"},
                                     {"Origin": "https://evil.example.com"}, {"Origin": "null"}, {},
                                     {"Origin": SITE, "Sec-Fetch-Site": "cross-site"}])
def test_other_sites_cannot_use_it(web, provider, headers):
    sign_in(web, provider)
    for method, path in (("POST", "/api/harness/chat"), ("DELETE", "/auth/session"), ("POST", "/auth/session/start"),
                         ("POST", "/auth/session")):
        assert web.request(method, path, headers=headers).status_code == 403
    assert web.get("/api/harness/x", headers=APP).status_code == 200


def test_reads_from_a_neighbour_are_refused_too(web, provider):
    sign_in(web, provider)
    assert web.get("/api/harness/x", headers={"Sec-Fetch-Site": "same-site"}).status_code == 403
    assert web.get("/api/harness/x", headers={"Sec-Fetch-Site": "none"}).status_code == 200      # its address typed


def test_an_answer_nobody_asked_for(web, provider):
    assert web.post("/auth/session", headers=APP, json={"code": "c", "state": "s"}).status_code == 400
    web.post("/auth/session/start", headers=APP)
    assert web.post("/auth/session", headers=APP, json={"code": "c", "state": "other"}).status_code == 400
    assert not provider.forms                                                # the code was not even tried


def test_the_token_is_checked(web, provider):
    from conftest import OTHER_KEY
    provider.key = OTHER_KEY
    assert sign_in(web, provider).status_code == 401
    provider.key, real = KEY, provider.nonce
    q = parse_qs(urlsplit(web.post("/auth/session/start", headers=APP).json()["url"]).query)
    assert q["nonce"][0] != real                                             # the provider answers with the old nonce
    assert web.post("/auth/session", headers=APP, json={"code": "c", "state": q["state"][0]}).status_code == 400
    assert COOKIE not in web.cookies


def test_administrators_need_their_second_factor(web, provider):
    provider.groups = ["admins"]
    r = sign_in(web, provider)
    assert r.status_code == 401 and "Two-factor" in r.json()["detail"] and COOKIE not in web.cookies
    provider.amr = ("pwd", "otp")
    assert sign_in(web, provider).json()["user"]["profile"] == "admin"


def test_renewed_once_for_requests_at_the_same_time(web, provider):
    with web:
        provider.lasts = 30                                                  # ends within the minute: renewed at next use
        sign_in(web, provider)
        provider.lasts = 300
        codes = []
        threads = [threading.Thread(target=lambda: codes.append(web.get("/api/harness/x", headers=APP).status_code)) for _ in range(8)]
        [t.start() for t in threads]; [t.join() for t in threads]
        assert codes == [200] * 8
        assert [f["grant_type"] for _, f in provider.forms] == ["authorization_code", "refresh_token"]


def test_over_when_the_provider_says_so_not_when_it_is_away(web, provider):
    provider.lasts = -5
    provider.answer = None
    q = parse_qs(urlsplit(web.post("/auth/session/start", headers=APP).json()["url"]).query)
    provider.nonce, provider.lasts = q["nonce"][0], 2
    assert web.post("/auth/session", headers=APP, json={"code": "c", "state": q["state"][0]}).status_code == 200
    provider.answer = httpx.Response(502, text="gone")
    assert web.get("/api/harness/x", headers=APP).status_code == 200         # still valid a moment
    time.sleep(2.1)
    assert web.get("/api/harness/x", headers=APP).status_code == 503
    assert web.get("/auth/session").status_code == 503                       # the app does not sign out
    provider.answer = httpx.Response(400, json={"error": "invalid_grant"})
    assert web.get("/api/harness/x", headers=APP).status_code == 401
    provider.answer = None
    assert web.get("/auth/session").json() == {"signed_in": False}


def test_survives_a_restart_and_the_file_says_nothing(provider, tmp_path):
    first = gateway(provider, tmp_path)
    sign_in(first, provider)
    number = first.cookies[COOKIE]
    again = gateway(provider, tmp_path)
    assert again.get("/api/harness/x", headers={"Cookie": f"{COOKIE}={number}"}).status_code == 200
    f = tmp_path / "s.sqlite3"
    assert f.stat().st_mode & 0o077 == 0
    row = repr(sqlite3.connect(f).execute("SELECT * FROM sessions").fetchall())
    assert number not in row and not re.search(r"""['"](r0['"]|eyJ)""", row)       # quoted: sealed text may hold "r0" by chance


@pytest.mark.parametrize("column,days", [("created", 91), ("used", 31)])
def test_ends_with_time(web, provider, tmp_path, column, days):
    sign_in(web, provider)
    db = sqlite3.connect(tmp_path / "s.sqlite3")
    db.execute(f"UPDATE sessions SET {column} = {column} - ?", (days * 86400,)); db.commit()
    assert web.get("/api/harness/x", headers=APP).status_code == 401


def test_apps_with_their_token_and_the_secret_of_a_confidential_client(provider, tmp_path):
    web = gateway(provider, tmp_path, client_secret="shh")
    sign_in(web, provider)
    assert "client_id" not in provider.forms[0][1]                           # said once, in the Authorization header
    assert web.get("/api/harness/x", headers={"Authorization": token("bob")}).json()["headers"]["x-airanis-user"] == "bob"
    assert web.get("/api/harness/x", headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_off_by_default(gw):
    assert gw.get("/auth/session").status_code == 404 and gw.post("/auth/session/start").status_code == 404


@pytest.mark.parametrize("line", ['url = "http://app.example.org/"', 'url = "https://app.example.org"',
                                  'url = "https://app.example.org/"\nclient_id = "unknown"',
                                  'url = "https://app.example.org/"\nclient_secret_env = "NONE"'])
def test_settings_that_cannot_work(tmp_path, line):
    f = tmp_path / "gateway.toml"
    f.write_text(f'[oidc]\nissuer = "{ISSUER}"\naudiences = ["airanis-web"]\n[web_session]\n{line}\n')
    with pytest.raises(ValueError, match="web_session"):
        config.load(str(f), {})


def test_kept_beside_the_limits(tmp_path):
    f = tmp_path / "gateway.toml"
    f.write_text(f'[oidc]\nissuer = "{ISSUER}"\naudiences = ["airanis-web"]\n[web_session]\nurl = "{SITE}/"\n[limits]\nstate = "data/limits.sqlite3"\n')
    assert config.load(str(f), {}).web_session.file == "data/sessions.sqlite3"
