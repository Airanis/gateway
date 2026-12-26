"""What the administrator looks at from the apps (Settings, This server): is everything well, and if not, what to do.

    GET /admin/state  -> {checks: [{id, state: "ok" | "warn" | "bad", title, text}], at}

Each check is written in the server's language, so the apps show it as it is. Nothing is repaired or sent anywhere: the
gateway asks its own services, reads the disk and the date install/airanis.sh leaves after a backup, and opens a TLS
connection to the addresses of this installation (sign-in server, web app) to read when their certificates end.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import ssl
import time
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request

from .releases import SERVICES
from .texts import T

DAY = 86400
BACKUP_LATE, CERTIFICATE_SOON = 8 * DAY, 14
WORST = {"bad": 0, "warn": 1, "ok": 2}


def certificate_days(host: str, port: int) -> int:
    """Days left; negative or an exception when the certificate is already refused."""
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=5) as raw, context.wrap_socket(raw, server_hostname=host) as s:
        return int((ssl.cert_time_to_seconds(s.getpeercert()["notAfter"]) - time.time()) // DAY)


def install(app: FastAPI, cfg, admin: Callable, client: Callable, releases, certificate: Callable[[str, int], int] = certificate_days) -> None:
    folder = Path(cfg.limits_state).parent if cfg.limits_state else None

    def check(ident: str, state: str, title: str, key: str, **values) -> dict:
        return {"id": ident, "state": state, "title": title, "text": T(f"state.{key}", **values)}

    async def service(route) -> dict:
        try:
            r = await client().get(route.upstream.rstrip("/") + "/health", timeout=5)
            r.raise_for_status()
            said = r.json()
        except (httpx.HTTPError, ValueError):
            return check(route.name, "bad", route.name, "down", name=route.name)
        version = said.get("version") if isinstance(said, dict) else ""
        text = check(route.name, "ok", route.name, "up_version" if version else "up", version=version)
        if route.name == "harness" and said.get("model"):
            text["text"] += " " + T("state.model" if said.get("local", True) else "state.model_remote", model=said["model"])
        return text

    def disk() -> dict | None:
        if folder is None or not folder.is_dir():
            return None
        d = shutil.disk_usage(folder)
        free = d.free / d.total
        state = "bad" if free < .03 or d.free < 1e9 else "warn" if free < .1 or d.free < 5e9 else "ok"
        return check("disk", state, T("state.disk_title"), "disk" if state == "ok" else "disk_low", free=f"{d.free / 1e9:.0f}", total=f"{d.total / 1e9:.0f}")

    def backup() -> dict | None:
        if folder is None:
            return None
        title = T("state.backup_title")
        try:
            at = float(json.loads((folder / "backup.json").read_text())["at"])
        except (OSError, ValueError, KeyError, TypeError):
            return check("backup", "warn", title, "backup_never")
        days = max(0, int((time.time() - at) // DAY))
        return check("backup", "warn" if days * DAY >= BACKUP_LATE else "ok", title, "backup_today" if days == 0 else "backup_days", days=days)

    async def certificates() -> list[dict]:
        hosts = {}
        for url in (cfg.oidc.issuer, cfg.web_session.url):
            u = urlsplit(url or "")
            if u.scheme == "https" and u.hostname:
                hosts[u.hostname] = u.port or 443

        async def one(host: str, port: int) -> dict:
            try:
                days = await asyncio.wait_for(asyncio.to_thread(certificate, host, port), 12)
            except ssl.SSLCertVerificationError as exc:
                return check(f"certificate:{host}", "bad", host, "certificate_bad", reason=exc.verify_message)
            except (OSError, ValueError, KeyError, asyncio.TimeoutError):
                # Some home networks do not lead back to their own public address: the phones may well reach it.
                return check(f"certificate:{host}", "warn", host, "certificate_unknown")
            return check(f"certificate:{host}", "warn" if days < CERTIFICATE_SOON else "ok", host, "certificate_soon" if days < CERTIFICATE_SOON else "certificate", days=days)
        return list(await asyncio.gather(*(one(h, p) for h, p in hosts.items())))

    async def updates() -> dict:
        title, known = T("state.updates_title"), await releases.state(client())
        if not known["enabled"]:
            return check("updates", "ok", title, "updates_off")
        if known["services"]:
            return check("updates", "warn", title, "updates_late", names=", ".join(f"{s['name']} {s['latest']}" for s in known["services"]))
        return check("updates", "ok" if known["checked_at"] else "warn", title, "updates_none" if known["checked_at"] else "updates_unread")

    @app.get("/admin/state")
    async def state(request: Request) -> dict:
        admin(request)
        found = await asyncio.gather(*(service(r) for r in cfg.routes if r.name in SERVICES))
        version = os.environ.get("AIRANIS_VERSION", "")
        checks = [check("gateway", "ok", "gateway", "up_version" if version else "up", version=version), *found,
                  *filter(None, (disk(), backup())), *await certificates(), await updates()]
        return {"checks": sorted(checks, key=lambda c: WORST[c["state"]]), "at": int(time.time())}
