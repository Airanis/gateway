import asyncio

import httpx
from conftest import Keys, token
from fastapi.testclient import TestClient

from airanis_gateway.app import create_app
from airanis_gateway.config import Config, OidcConfig, ProfileRules, Route
from airanis_gateway.releases import Releases, newest

HAVE = {"harness": "0.9.0", "store": "0.2.0", "memory": ""}


def world(asked):
    def answer(r: httpx.Request) -> httpx.Response:
        if r.url.host != "api.github.com":
            return httpx.Response(200, json={"ok": True, "version": HAVE[r.url.host]})
        asked.append(r)
        repo = r.url.path.split("/")[3]
        if repo == "memory":
            return httpx.Response(403, json={"message": "rate limit"})
        names = {"android": ["name-finder-1", "v0.3.0", "v0.2.5"], "store": ["v0.2.0", "v0.1.0"]}.get(repo, ["v0.9.0", "v0.10.0", "nightly"])
        return httpx.Response(200, json=[{"name": n, "tag_name": n} for n in names])
    return httpx.MockTransport(answer)


def config(on):
    return Config(oidc=OidcConfig(issuer="https://auth.example.org", audiences=["app"]), profiles=ProfileRules(admin_groups=["admins"], admin_mfa=False),
                  routes=[Route(n, f"/api/{n}", f"http://{n}") for n in HAVE], check_releases=on)


def test_newest_compares_numbers():
    assert newest(["v0.9.0", "v0.10.0", "nightly", "1.0"]) == "0.10.0" and newest([]) == ""


def test_off_nothing_is_asked():
    asked = []
    with TestClient(create_app(config(False), keys=Keys(), transport=world(asked))) as c:
        r = c.get("/app/releases", headers={"Authorization": token(groups=["admins"])}).json()
    assert r["enabled"] is False and r["services"] == [] and asked == []


def test_only_older_services_and_only_for_administrators(monkeypatch):
    monkeypatch.setenv("AIRANIS_VERSION", "0.10.0")
    asked = []
    with TestClient(create_app(config(True), keys=Keys(), transport=world(asked))) as c:
        for _ in range(100):
            r = c.get("/app/releases", headers={"Authorization": token(groups=["admins"])}).json()
            if r["android"]:
                break
        assert c.get("/app/releases", headers={"Authorization": token()}).status_code == 403
        assert c.get("/app/releases").status_code == 401
    # The gateway and the store are up to date, the memory's version is unknown.
    assert r["services"] == [{"name": "harness", "installed": "0.9.0", "latest": "0.10.0", "url": "https://github.com/Airanis/harness/tags"}]
    assert r["android"] == "0.3.0" and len(asked) == 5
    assert all(not q.content and "0.9.0" not in str(q.url) + str(q.headers) for q in asked)


def test_a_failure_keeps_what_was_known():
    rel = Releases(config(True), world([]))
    assert asyncio.run(rel.check()) is False and rel.checked_at == 0 and rel.latest["harness"] == "0.10.0"
