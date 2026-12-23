"""Extensions: routes of your own, mounted by the gateway (same model as the harness's extensions).

For a little logic of your own in front of the services (a page of a reading app's statistics, a webhook, a route
that gathers two services…) without writing and deploying another service. A module listed in [extensions] enabled
defines EXTENSION, an Extension with a FastAPI router:

    from fastapi import APIRouter, Request
    from airanis_gateway.extensions import Extension

    class Hello(Extension):
        name = "hello"
        prefix = "/api/hello"
        profiles = ("admin", "user")

        def setup(self, host):
            self.greeting = host.config.get("greeting", "Hello")
            self.router = APIRouter()

            @self.router.get("/")
            async def hello(request: Request):
                who = self.who(request)                  # the gateway's identity, already checked
                return {"text": f"{self.greeting}, {who.name}"}

    EXTENSION = Hello()

The gateway authenticates every request of the extension and checks its profiles before the handler runs (unless
`anonymous = True`); the handler reads the identity with `self.who(request)`. To call an internal service with that
identity, `await host.call("store", "GET", "/miniapps", who)` sends the route's token and the identity headers, as
the relay does. Settings: [extensions.<name>] in gateway.toml (host.config). An extension's prefix may not be one
of a route's, nor /auth, /app, /health.
"""
from __future__ import annotations

import importlib
import logging
import sys
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request

from .auth import Identity
from .config import PROFILES, Config
from .texts import T

logger = logging.getLogger("airanis.gateway.extensions")

RESERVED = ("/auth", "/app", "/health")


@dataclass
class Host:
    """What the gateway lends to an extension at setup."""
    config: dict = field(default_factory=dict)       # its [extensions.<name>] table
    gateway: Config | None = None
    client: Callable[[], httpx.AsyncClient] | None = None

    def identity_headers(self, who: Identity) -> dict:
        cfg = self.gateway
        return {cfg.user_header: who.user_id, cfg.profile_header: who.profile,
                cfg.name_header: quote(who.name[:120], safe=""),
                cfg.groups_header: ",".join(quote(g[:80], safe="") for g in list(who.groups)[:50])}

    async def call(self, route: str, method: str, path: str, who: Identity | None = None, **kwargs: Any) -> httpx.Response:
        """A request to the service of the route named [route], with its token and the caller's identity."""
        r = next((r for r in self.gateway.routes if r.name == route), None)
        if r is None:
            raise KeyError(route)
        headers = dict(kwargs.pop("headers", None) or {})
        if r.token:
            headers["Authorization"] = f"Bearer {r.token}"
        if who is not None:
            headers.update(self.identity_headers(who))
        return await self.client().request(method, r.upstream + "/" + path.lstrip("/"), headers=headers, **kwargs)


class Extension:
    name: str = ""                                   # unique; its settings are [extensions.<name>]
    prefix: str = ""                                 # public path prefix, e.g. "/api/hello"
    profiles: tuple = ("admin", "user")              # profiles allowed (child must be named to be let in)
    anonymous: bool = False                          # reachable without signing in (no identity)
    router: Any = None                               # fastapi.APIRouter, made in setup()

    def setup(self, host: Host) -> None:
        """Called once at start, with the extension's settings."""

    @staticmethod
    def who(request: Request) -> Identity | None:
        return getattr(request.state, "who", None)


def load(cfg: Config, extra: dict | None = None) -> list[Extension]:
    """The extensions listed in cfg.extensions (module paths), plus [extra] ({name: Extension}, for tests)."""
    for folder in cfg.extension_path:
        if folder not in sys.path:
            sys.path.insert(0, folder)
    found: list[Extension] = []
    for module in cfg.extensions:
        ext = getattr(importlib.import_module(module), "EXTENSION", None)
        if not isinstance(ext, Extension):
            raise ValueError(f"extension module {module}: no EXTENSION")
        found.append(ext)
    found += list((extra or {}).values())
    return found


def mount(app: FastAPI, cfg: Config, extensions: list[Extension], auth: Callable[[Request], Identity],
          client: Callable[[], httpx.AsyncClient]) -> None:
    """Sets each extension up and mounts its router behind the gateway's sign-in and profile check."""
    names, prefixes = set(), {r.prefix for r in cfg.routes}
    for ext in extensions:
        prefix = "/" + ext.prefix.strip("/")
        if not ext.name or ext.name in names:
            raise ValueError(f"extension {ext.name!r}: missing or repeated name")
        if prefix == "/" or prefix in prefixes or any(prefix == p or prefix.startswith(p + "/") or p.startswith(prefix + "/")
                                                     for p in (*prefixes, *RESERVED)):
            raise ValueError(f"extension {ext.name}: prefix {prefix} collides with a route")
        unknown = set(ext.profiles) - set(PROFILES)
        if unknown:
            raise ValueError(f"extension {ext.name}: unknown profiles {sorted(unknown)}")
        ext.setup(Host(config=dict(cfg.extension_settings.get(ext.name, {})), gateway=cfg, client=client))
        if ext.router is None:
            raise ValueError(f"extension {ext.name}: no router")

        app.include_router(ext.router, prefix=prefix, dependencies=[Depends(_guard(ext, auth))])
        names.add(ext.name)
        prefixes.add(prefix)
        logger.info("extension %s mounted at %s", ext.name, prefix)


def _guard(ext: Extension, auth: Callable[[Request], Identity]):
    """The check run before every handler of [ext]: signed in, with one of its profiles."""
    def guard(request: Request) -> None:
        request.state.who = None
        if ext.anonymous:
            return
        who = auth(request)
        if who.profile not in ext.profiles:
            logger.warning("refused %s %s for %s (%s)", request.method, request.url.path, who.user_id, who.profile)
            raise HTTPException(403, T("route.forbidden"))
        request.state.who = who
    return guard
