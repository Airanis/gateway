import json

from urllib.parse import unquote

from conftest import seen, token

ALICE = {"Authorization": token("alice")}
KID = {"Authorization": token("sam", groups=["kids"])}


def test_relay_sends_identity_and_service_token_only(gw):
    r = seen(gw.post("/api/harness/chat?x=1", headers={**ALICE, "X-Airanis-User": "authelia:mallory",
                                                       "X-Airanis-Profile": "admin", "Cookie": "c=1"},
                     json={"messages": []}))
    assert r["url"] == "http://harness/chat?x=1"
    h = r["headers"]
    assert h["x-airanis-user"] == "authelia:alice" and h["x-airanis-profile"] == "user"
    assert unquote(h["x-airanis-user-name"]) == "Alice"
    assert h["authorization"] == "Bearer h-token" and "cookie" not in h
    assert h["x-airanis-groups"] == ""
    fam = seen(gw.post("/api/harness/chat", headers={"Authorization": token("bob", groups=["famille Martin", "kids"]),
                                                    "X-Airanis-Groups": "admins"}, json={"messages": []}))
    assert [unquote(g) for g in fam["headers"]["x-airanis-groups"].split(",")] == ["famille Martin", "kids"]


def test_child_routes(gw):
    assert seen(gw.post("/api/harness/chat", headers=KID, json={}))["headers"]["x-airanis-profile"] == "child"
    assert gw.get("/api/harness/tools", headers=KID).status_code == 403
    assert gw.get("/api/memory/memories/notes/items", headers=KID).status_code == 403
    assert gw.get("/api/harness/tools", headers=ALICE).status_code == 200


def test_memories_are_per_user(gw):
    body = seen(gw.post("/api/harness/chat", headers=ALICE, json={"memories": ["notes"]}))["body"]
    assert '"memories": ["u' in body and '_notes"]' in body
    url = seen(gw.get("/api/memory/memories/notes/items", headers=ALICE))["url"]
    other = seen(gw.get("/api/memory/memories/notes/items", headers={"Authorization": token("bob")}))["url"]
    assert url != other and url.endswith("_notes/items") and "/memories/u" in url
    assert gw.get("/api/memory/memories", headers=ALICE).status_code == 403     # no listing of every memory
    assert gw.get("/api/memory/memories/..%2Fx/items", headers=ALICE).status_code in (400, 403, 404)


def test_misc(gw):
    assert gw.get("/api/nothing", headers=ALICE).text.startswith("<h1>")          # unknown GET: the web app
    assert gw.post("/api/nothing", headers=ALICE).status_code == 404
    assert gw.get("/api/harness/a/%2e%2e/%2e%2e/memory/x", headers=ALICE).status_code == 404
    assert gw.get("/api/memory/memories/.hidden/items", headers=ALICE).status_code == 400
    assert "authorization" not in seen(gw.get("/api/public/x"))["headers"]
    assert gw.post("/api/harness/chat", headers=ALICE, content=b"x" * 2000).status_code == 413


def test_memories_stay_per_user_whatever_the_content_type(gw):
    """A service may read JSON without a Content-Type, or with another case: the names are rewritten all the same."""
    raw = b'{"memories": ["u0123456789_notes"], "shared": []}'
    for kind in (None, "Application/JSON", "text/plain", "application/x-www-form-urlencoded", "application/octet-stream"):
        headers = {**ALICE, **({"content-type": kind} if kind else {})}
        body = json.loads(seen(gw.post("/api/harness/chat", headers=headers, content=raw))["body"])
        assert body["memories"] != ["u0123456789_notes"] and body["memories"][0].endswith("_u0123456789_notes"), kind
    foreign = b'{"shared": ["group.family.notes"]}'
    assert gw.post("/api/harness/chat", headers=ALICE, content=foreign).status_code == 403
    binary = b"not json: \x00\x01"
    assert gw.post("/api/harness/chat", headers=ALICE, content=binary).status_code == 200     # left as it is


def test_group_shared_memories(gw):
    fam = {"Authorization": token("alice", groups=["family"])}
    bob = {"Authorization": token("bob", groups=["family"])}
    eve = {"Authorization": token("eve", groups=["friends"])}
    a = seen(gw.get("/api/memory/memories/group.family.notes/items", headers=fam))["url"]
    b = seen(gw.get("/api/memory/memories/group.family.notes/items", headers=bob))["url"]
    assert a == b and "/memories/g" in a and a.endswith("_notes/items")            # the same memory for the group
    assert gw.get("/api/memory/memories/group.family.notes/items", headers=eve).status_code == 403   # not a member
    friends = {"Authorization": token("alice", groups=["family", "friends"])}
    assert gw.get("/api/memory/memories/group.friends.notes/items", headers=friends).status_code == 403  # not shared
    body = seen(gw.post("/api/harness/chat", headers=fam, json={"memories": ["notes"], "shared": ["group.family.notes"]}))["body"]
    assert '"shared": ["g' in body and '"memories": ["u' in body
    assert gw.post("/api/harness/chat", headers=eve, json={"shared": ["group.family.notes"]}).status_code == 403
    assert seen(gw.get("/auth/me", headers=friends))["shared_memories"] == ["family"]


def test_generic_app_signs_in_before_reading_the_settings(gw):
    assert gw.get("/app/sign-in").status_code == 404           # off by default
    assert gw.get("/app/config", headers=ALICE).status_code == 404
    from fastapi.testclient import TestClient
    from airanis_gateway.app import create_app
    from airanis_gateway.config import AppSettings, Config, OidcConfig
    on = TestClient(create_app(Config(oidc=OidcConfig(issuer="https://auth.test", audiences=["app"]),
                                      app=AppSettings(generic=True, memory_name="secret-name"))))
    r = on.get("/app/sign-in")
    assert r.json() == {"airanis": 1, "oidc": {"issuer": "https://auth.test", "client_id": "app", "device_client_id": "",
                                               "scopes": "openid profile email groups offline_access"}}
    assert "secret-name" not in r.text
    assert on.get("/app/config").status_code == 401            # never without a signed-in person


def test_the_example_gives_the_memory_its_token():
    from pathlib import Path

    from airanis_gateway import config
    cfg = config.load(str(Path(__file__).parent.parent / "gateway.example.toml"), {"AIRANIS_MEMORY_TOKEN": "t"})
    assert next(r for r in cfg.routes if r.name == "memory").token == "t"
