"""New versions of Airanis, for the administrator: off unless [updates] check_releases = true in gateway.toml.

Once a week the gateway reads the public list of versions of each service, and of the Android app, on GitHub. It sends
nothing about this installation: GitHub sees the server's address, never the phones. Nothing is downloaded or installed.

  GET /app/releases  (administrators)  -> {enabled, checked_at, services: [{name, installed, latest, url}], android}

`services`: those older than the last version. What is installed comes from each service's /health (AIRANIS_VERSION, set
in the published images); a service built from source says nothing and is left out. `android`: the last version of the
published app, which compares it with its own.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time

import httpx

from .config import Config

logger = logging.getLogger("airanis.gateway.releases")

API = "https://api.github.com/repos/Airanis"
SERVICES = ("gateway", "harness", "store", "memory")       # the names of their routes in gateway.toml too
WEEK = 7 * 86400
RETRY = 86400
VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def number(version: str) -> tuple[int, ...] | None:
    """"v0.10.2" -> (0, 10, 2); None for anything else (a tag that is not a version)."""
    m = VERSION.match(version or "")
    return tuple(int(x) for x in m.groups()) if m else None


def newest(names) -> str:
    return max((n for n in names if number(n)), key=number, default="").removeprefix("v")


class Releases:
    def __init__(self, cfg: Config, transport: httpx.AsyncBaseTransport | None = None):
        self.cfg, self.transport = cfg, transport
        self.latest: dict[str, str] = {}
        self.checked_at = 0.0

    async def check(self) -> bool:
        """Reads the last versions; False when one could not be read (what was known is kept)."""
        complete = True
        # The machine's proxy settings are followed (trust_env), unlike the relay to the services.
        async with httpx.AsyncClient(transport=self.transport, timeout=20, headers={"Accept": "application/vnd.github+json"}) as c:
            for name in (*SERVICES, "android"):
                # The images are published on version tags, the app as a release (drafts are never listed).
                kind, field = ("releases", "tag_name") if name == "android" else ("tags", "name")
                try:
                    r = await c.get(f"{API}/{name}/{kind}", params={"per_page": 100})
                    r.raise_for_status()
                    if last := newest(x.get(field, "") for x in r.json()):
                        self.latest[name] = last
                except (httpx.HTTPError, ValueError, AttributeError, TypeError) as e:
                    logger.warning("versions of %s not read: %s", name, type(e).__name__)
                    complete = False
        if complete:
            self.checked_at = time.time()
        return complete

    async def watch(self) -> None:
        while True:
            await asyncio.sleep(WEEK if await self.check() else RETRY)

    async def installed(self, client: httpx.AsyncClient) -> dict[str, str]:
        async def version(route) -> tuple[str, str]:
            try:
                r = await client.get(route.upstream.rstrip("/") + "/health", timeout=5)
                return route.name, str(r.json().get("version") or "")
            except (httpx.HTTPError, ValueError, AttributeError):
                return route.name, ""
        found = dict(await asyncio.gather(*(version(r) for r in self.cfg.routes if r.name in SERVICES)))
        return {**found, "gateway": os.environ.get("AIRANIS_VERSION", "")}

    async def state(self, client: httpx.AsyncClient) -> dict:
        if not self.cfg.check_releases:
            return {"enabled": False, "checked_at": 0, "services": [], "android": ""}
        have = await self.installed(client)
        late = [{"name": n, "installed": have[n], "latest": self.latest[n], "url": f"https://github.com/Airanis/{n}/tags"}
                for n in SERVICES if number(have.get(n, "")) and n in self.latest and number(self.latest[n]) > number(have[n])]
        return {"enabled": True, "checked_at": int(self.checked_at), "services": late, "android": self.latest.get("android", "")}
