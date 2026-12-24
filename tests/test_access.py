import json

import httpx
from conftest import ISSUER, Keys, token
from fastapi.testclient import TestClient

from airanis_gateway import config as config_mod
from airanis_gateway.app import create_app
from airanis_gateway.config import Config, ForwardAuthConfig, OidcConfig, ProfileRules, Route


def rig(tmp_path, file=True, store=200):
    told = []

    def upstream(request: httpx.Request) -> httpx.Response:
        if "/admin/people/" in request.url.path:
            told.append((request.url.raw_path.decode(), json.loads(request.content), request.headers["authorization"], request.headers["x-airanis-user"]))
            return httpx.Response(store, json={})
        return httpx.Response(200, json={})
    cfg = Config(user_id_prefix="authelia:", oidc=OidcConfig(issuer=ISSUER, audiences=["app"]),
                 forward_auth=ForwardAuthConfig(enabled=True, secret="s" * 32), profiles=ProfileRules(admin_groups=["admins"], admin_mfa=False),
                 routes=[Route("store", "/api/store", "http://store", token="s-token", profiles=["admin", "user"])],
                 access_settings=str(tmp_path / "access.json") if file else "")
    client = TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(upstream)))
    return client, {"Authorization": token("root", ["admins"])}, {"Authorization": token("bob")}, told


def test_cut_at_once_everywhere_and_given_back(tmp_path):
    client, admin, bob, told = rig(tmp_path)
    assert client.get("/api/store/x", headers=bob).status_code == 200
    got = client.put("/admin/access/authelia:bob", headers=admin, json={"cut": True}).json()
    assert got["background"] and got["cut"][0]["id"] == "authelia:bob" and got["cut"][0]["by"] == "authelia:root"
    assert told == [("/admin/people/authelia%3Abob/access", {"cut": True}, "Bearer s-token", "authelia:root")]
    forwarded = {"Remote-User": "bob", "X-Forward-Auth-Secret": "s" * 32}
    for path in ("/api/store/x", "/auth/me", "/app/models"):
        r = client.get(path, headers=bob)
        assert r.status_code == 403 and "cut" in r.json()["detail"]
    fa = ForwardAuthConfig()
    assert client.get("/auth/me", headers={fa.user_header: "bob", fa.secret_header: "s" * 32}).status_code == 403, forwarded
    assert client.get("/api/store/x", headers=admin).status_code == 200
    again, admin, bob, _ = rig(tmp_path)                                  # a restart keeps it
    assert again.get("/api/store/x", headers=bob).status_code == 403
    assert again.put("/admin/access/authelia:bob", headers=admin, json={"cut": False}).json()["cut"] == []
    assert again.get("/api/store/x", headers=bob).status_code == 200


def test_for_administrators_never_oneself(tmp_path):
    client, admin, bob, told = rig(tmp_path)
    assert client.get("/admin/access").status_code == 401 and client.get("/admin/access", headers=bob).status_code == 403
    assert client.put("/admin/access/authelia:root", headers=bob, json={"cut": True}).status_code == 403
    assert client.put("/admin/access/authelia:root", headers=admin, json={"cut": True}).status_code == 400
    for bad in ({}, {"cut": "yes"}, [1]):
        assert client.put("/admin/access/authelia:bob", headers=admin, json=bad).status_code == 400
    assert not told and client.get("/admin/access", headers=admin).json() == {"editable": True, "cut": []}


def test_store_not_told_or_nowhere_to_keep_it(tmp_path):
    client, admin, bob, _ = rig(tmp_path, store=404)
    assert client.put("/admin/access/authelia:bob", headers=admin, json={"cut": True}).json()["background"] is False
    assert client.get("/api/store/x", headers=bob).status_code == 403          # cut all the same
    fixed, admin, _, _ = rig(tmp_path, file=False)
    assert not fixed.get("/admin/access", headers=admin).json()["editable"]
    assert fixed.put("/admin/access/authelia:bob", headers=admin, json={"cut": True}).status_code == 409


def test_kept_beside_the_counts(tmp_path):
    path = tmp_path / "gateway.toml"
    path.write_text('[limits]\nstate = "/data/limits.sqlite3"\n')
    assert config_mod.load(str(path), {}).access_settings == "/data/access.json"
