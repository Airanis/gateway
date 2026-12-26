import json
import shutil
import ssl
import time
from collections import namedtuple

import httpx
import pytest
from conftest import ISSUER, Keys, token
from fastapi.testclient import TestClient

from airanis_gateway import maintenance
from airanis_gateway.app import create_app
from airanis_gateway.config import Config, OidcConfig, ProfileRules, Route

ROOM = namedtuple("usage", "total used free")


@pytest.fixture
def look(tmp_path, monkeypatch):
    """The administrator's page, for a server in this condition: {id: (state, text)}."""
    def run(down=(), days=60, free=400e9, backup=None, who=("ana", ["admins"])):
        def answer(r: httpx.Request):
            if r.url.host in down:
                raise httpx.ConnectError("no")
            return httpx.Response(200, json={"ok": True, "version": "0.4.0", **({"model": "qwen3", "local": True} if r.url.host == "harness" else {})})

        def certificate(host, port):
            if isinstance(days, Exception):
                raise days
            return days
        monkeypatch.setattr(shutil, "disk_usage", lambda _: ROOM(500e9, 500e9 - free, free))
        if backup is not None:
            (tmp_path / "backup.json").write_text(backup)
        cfg = Config(oidc=OidcConfig(issuer=ISSUER, audiences=["app"]), profiles=ProfileRules(admin_groups=["admins"], admin_mfa=False), limits_state=str(tmp_path / "limits.sqlite3"),
                     routes=[Route(n, f"/api/{n}", f"http://{n}") for n in ("harness", "store", "memory", "files")])
        with TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(answer), certificate=certificate)) as gw:
            r = gw.get("/admin/state", headers={"Authorization": token(who[0], groups=who[1])})
        return r if r.status_code != 200 else {c["id"]: (c["state"], c["text"]) for c in r.json()["checks"]}
    return run


def test_all_is_well(look):
    seen = look(backup=json.dumps({"at": time.time() - 3 * 86400}))
    assert {s for s, _ in seen.values()} == {"ok"} and "files" not in seen
    assert "0.4.0" in seen["store"][1] and "qwen3" in seen["harness"][1] and "3 day" in seen["backup"][1] and "400 GB" in seen["disk"][1]


def test_what_is_wrong_comes_first_and_says_what_to_do(look):
    seen = look(down=("memory",), days=5, free=20e9)
    assert list(seen)[0] == "memory" and seen["memory"][0] == "bad" and "docker compose logs memory" in seen["memory"][1]
    assert seen["disk"][0] == "warn" and seen["backup"][0] == "warn" and "airanis.sh" in seen["backup"][1]
    host = next(k for k in seen if k.startswith("certificate:"))
    assert seen[host][0] == "warn" and "5 day" in seen[host][1]


@pytest.mark.parametrize("days, state", [(OSError(), "warn"), (ssl.SSLCertVerificationError("bad"), "bad"), (14, "ok"), (13, "warn")])
def test_certificates(look, days, state):
    if isinstance(days, ssl.SSLCertVerificationError):
        days.verify_message = "certificate has expired"
    seen = look(days=days)
    assert next(v for k, v in seen.items() if k.startswith("certificate:"))[0] == state


def test_an_old_or_unreadable_backup(look):
    assert look(backup=json.dumps({"at": time.time() - 9 * 86400}))["backup"][0] == "warn"
    for bad in ("", "[]", '{"at": "x"}'):
        assert look(backup=bad)["backup"][0] == "warn"
    assert look(free=500e6)["disk"][0] == "bad"


def test_administrators_only(look):
    assert look(who=("bob", [])).status_code == 403


def test_a_real_certificate_is_refused_when_nobody_answers():
    with pytest.raises(OSError):
        maintenance.certificate_days("127.0.0.1", 9)
