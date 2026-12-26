import io
import json
import zipfile

import httpx
import pytest
from conftest import ISSUER, Keys, token
from fastapi.testclient import TestClient

from airanis_gateway import backup
from airanis_gateway.app import create_app, memory_scope
from airanis_gateway.config import Config, OidcConfig, ProfileRules, Route

PASSWORD = {"password": "correct horse"}


class Services:
    """A store and a memory, as far as the backup sees them."""
    def __init__(self):
        self.zip, self.back, self.memories, self.down, self.calls = b"PK" + b"store-of-alice" * 300_000, None, {}, "", []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url, who = request.url, request.headers.get("x-airanis-user")
        self.calls.append((request.method, url.host, url.path, who, request.headers.get("authorization")))
        if self.down and self.down in f"{request.method} {url.host}{url.path}":
            return httpx.Response(503)
        if url.host == "store":
            if request.method == "GET":
                return httpx.Response(200, content=self.zip)
            self.back = request.content
            return httpx.Response(200, json={"restored": 3, "kept": 1, "files": 2, "vault": "none"})
        if url.path == "/memories":
            return httpx.Response(200, json={"memories": list(self.memories)})
        _, _, name, action, *rest = url.path.split("/")
        items = self.memories.setdefault(name, {})
        if action == "backup":
            at, n = int(url.params["offset"]), int(url.params["limit"])
            page = [{"id": k, "text": t, "meta": m} for k, (t, m) in list(items.items())[at:at + n]]
            return httpx.Response(200, json={"items": page, "exclusions": ["no health"] if not at else [], "next": at + n if len(page) == n else None})
        if action == "items":
            return httpx.Response(200, content=b"scan of " + rest[0].encode())
        body = json.loads(request.content)
        new = [i for i in body["items"] if i["id"] not in items]
        items.update({i["id"]: (i["text"], i["meta"] | ({"file": i["file_base64"]} if "file_base64" in i else {})) for i in new})
        return httpx.Response(200, json={"restored": len(new), "already": len(body["items"]) - len(new)})


@pytest.fixture
def services():
    return Services()


@pytest.fixture
def gw(services, monkeypatch):
    monkeypatch.setattr(backup, "ROUNDS", 100_000)
    cfg = Config(oidc=OidcConfig(issuer=ISSUER, audiences=["app"]), profiles=ProfileRules(child_groups=["kids"]),
                 routes=[Route("store", "/api/store", "http://store", token="s", profiles=["admin", "user", "child"]),
                         Route("memory", "/api/memory", "http://memory", token="m", scope_memories=True)])
    return TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(services)))


def me(name="alice", **k):
    return {"Authorization": token(name, **k)}


def name_of(user, memory):
    return f"{memory_scope(user)}_{memory}"


def test_there_and_back(gw, services):
    services.memories = {name_of("alice", "chat"): {f"i{n}": (f"fact {n}", {"kind": "fact"}) for n in range(450)},
                         name_of("alice", "documents"): {"d1": ("the invoice", {"kind": "document"})},
                         name_of("bob", "chat"): {"b1": ("secret of bob", {})}}
    r = gw.post("/auth/backup", json=PASSWORD, headers=me())
    assert r.status_code == 200 and "airanis-backup" in r.headers["content-disposition"]
    file = r.content
    assert file.startswith(backup.MAGIC) and b"store-of-alice" not in file and b"fact" not in file
    assert not any(name_of("bob", "chat") in path for _, _, path, _, _ in services.calls)
    mine = {k: dict(v) for k, v in services.memories.items()}
    services.memories = {}
    r = gw.put("/auth/backup", content=file, headers=me() | {"X-Airanis-Password": "correct%20horse"})
    assert r.json() == {"restored": 3, "kept": 1, "files": 2, "vault": "none", "memories": 451}
    assert services.back == services.zip
    chat = name_of("alice", "chat")
    assert services.memories[chat] == mine[chat] and "file" in services.memories[name_of("alice", "documents")]["d1"][1]
    # The same file for another account: under their own names.
    gw.put("/auth/backup", content=file, headers=me("dora") | {"X-Airanis-Password": "correct%20horse"})
    assert len(services.memories[name_of("dora", "chat")]) == 450
    assert services.calls[-1][3] == "dora"


def test_refused_before_anything_is_touched(gw, services):
    file = gw.post("/auth/backup", json=PASSWORD, headers=me()).content
    piece = backup.PIECE + 20
    swapped = file[:28] + file[28 + piece:28 + 2 * piece] + file[28:28 + piece] + file[28 + 2 * piece:]
    for bad, password in ((file, "wrong"), (file[:-1], "correct%20horse"), (file[:28 + piece], "correct%20horse"), (swapped, "correct%20horse"),
                          (file[:20] + b"x" + file[21:], "correct%20horse"), (file + b"x", "correct%20horse"), (b"PK\x03\x04", "correct%20horse"), (b"", "x")):
        r = gw.put("/auth/backup", content=bad, headers=me() | {"X-Airanis-Password": password})
        assert r.status_code == 400 and r.json()["detail"]
    assert services.back is None and gw.put("/auth/backup", content=file, headers=me()).status_code == 400


def test_who_and_what(gw, services):
    assert gw.post("/auth/backup", json=PASSWORD).status_code == 401 and gw.put("/auth/backup", content=b"").status_code == 401
    for body in ({}, {"password": "short"}, {"password": 12345678}, []):
        assert gw.post("/auth/backup", json=body, headers=me()).status_code == 400
    # A child: the memory's route is not theirs.
    services.calls.clear()
    assert gw.post("/auth/backup", json=PASSWORD, headers=me("kid", groups=["kids"])).status_code == 200
    assert {c[1] for c in services.calls} == {"store"}


def test_a_service_down(gw, services):
    services.down = "GET store/backup"
    assert gw.post("/auth/backup", json=PASSWORD, headers=me()).status_code == 502
    services.down = ""
    services.memories = {name_of("alice", "chat"): {"i": ("fact", {})}}
    file = gw.post("/auth/backup", json=PASSWORD, headers=me()).content
    services.down = "POST memory"
    r = gw.put("/auth/backup", content=file, headers=me() | {"X-Airanis-Password": "correct%20horse"})
    assert r.status_code == 502 and gw.post("/auth/backup", json=PASSWORD, headers=me()).status_code == 200      # its turn was given back


def test_a_file_made_by_hand_stays_in_the_account(gw, services, tmp_path):
    """The password is the person's: they can seal anything. A memory's name must not lead elsewhere."""
    inside = io.BytesIO()
    with zipfile.ZipFile(inside, "w") as z:
        z.writestr("about.json", json.dumps({"format": 1, "memories": ["../../memories/" + name_of("bob", "chat")]}))
        z.writestr("store.zip", b"x")
        z.writestr("memory/0/0.json", json.dumps({"items": [{"id": "i", "text": "planted", "meta": {}}], "exclusions": [], "next": None}))
    head = backup.MAGIC + b"s" * 16 + (100_000).to_bytes(4, "big")
    sealer = backup.Sealer(backup.key_of("correct horse", b"s" * 16, 100_000), head)
    file = head + sealer.feed(inside.getvalue()) + sealer.end()
    r = gw.put("/auth/backup", content=file, headers=me() | {"X-Airanis-Password": "correct%20horse"})
    assert r.status_code == 400 and services.calls == [] and services.memories == {}
