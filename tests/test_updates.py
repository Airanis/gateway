import os
from pathlib import Path

import pytest

from conftest import token

ALICE = {"Authorization": token("alice")}
# Any real APK to read a manifest from; the test is skipped without one.
SAMPLE = Path(os.environ.get("AIRANIS_TEST_APK", "../android/app/build/outputs/apk/debug/app-debug.apk"))


def test_no_update_published(gw):
    assert gw.get("/app/android/version").status_code == 401
    assert gw.get("/app/android/version", headers=ALICE).status_code == 404


@pytest.mark.skipif(not SAMPLE.is_file(), reason="no APK to read")
def test_version_and_download(gw):
    from airanis_gateway.updates import Apk
    info = Apk(str(SAMPLE)).info()
    assert info["versionCode"] > 0 and info["versionName"] and len(info["sha256"]) == 64
    assert info["sha256"]


@pytest.mark.skipif(not SAMPLE.is_file(), reason="no APK to read")
def test_named_apps(tmp_path):
    import httpx
    from fastapi.testclient import TestClient
    from airanis_gateway.app import create_app
    from airanis_gateway.config import Config, OidcConfig
    from conftest import ISSUER, Keys, echo
    cfg = Config(user_id_prefix="authelia:", oidc=OidcConfig(issuer=ISSUER, audiences=["app"]),
                 android_apps={"kids": str(SAMPLE)}, static_dir=str(tmp_path))
    gw = TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(echo)))
    assert gw.get("/app/android/version", headers=ALICE).status_code == 404       # no main APK
    assert gw.get("/app/android/other/version", headers=ALICE).status_code == 404
    assert gw.get("/app/android/kids/version", headers=ALICE).json()["versionCode"] > 0
    r = gw.get("/app/android/kids/apk", headers=ALICE)
    assert r.status_code == 200 and len(r.content) == SAMPLE.stat().st_size


def test_models_are_served(tmp_path):
    import httpx
    from fastapi.testclient import TestClient
    from airanis_gateway.app import create_app
    from airanis_gateway.config import Config, OidcConfig
    from conftest import ISSUER, Keys, echo
    zip_file = tmp_path / "model.zip"
    zip_file.write_bytes(b"PK model")
    cfg = Config(user_id_prefix="authelia:", oidc=OidcConfig(issuer=ISSUER, audiences=["app"]),
                 models={"vosk-fr": str(zip_file)}, static_dir=str(tmp_path))
    gw = TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(echo)))
    assert gw.get("/app/models/vosk-fr").status_code == 401
    assert gw.get("/app/models/other", headers=ALICE).status_code == 404
    assert gw.get("/app/models/vosk-fr", headers=ALICE).content == b"PK model"


def test_model_links(tmp_path):
    import httpx
    from fastapi.testclient import TestClient
    from airanis_gateway.app import create_app
    from airanis_gateway.config import Config, OidcConfig
    from conftest import ISSUER, Keys, echo
    task = tmp_path / "gemma.task"
    task.write_bytes(b"x" * 100)
    cfg = Config(user_id_prefix="authelia:", oidc=OidcConfig(issuer=ISSUER, audiences=["app"]), models={"llm": str(task)})
    gw = TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(echo)))
    assert gw.get("/app/models", headers=ALICE).json()["items"] == [{"name": "llm", "size": 100, "file": "gemma.task"}]
    link = gw.get("/app/models/llm/link", headers=ALICE).json()["url"]
    r = gw.get(link)                                                    # no sign-in: the link is enough
    assert r.status_code == 200 and r.content == b"x" * 100 and r.headers["content-type"] == "application/octet-stream"
    assert gw.get(link.replace("t=", "t=1")).status_code == 401
    assert gw.get("/app/models/llm?t=1.abc").status_code == 401
    assert gw.get("/app/models/llm/link").status_code == 401
