"""The gateway: the only public door of an Airanis installation.

Every request is authenticated (auth.py), matched to a route of gateway.toml, checked against the route's
profiles and allowed paths, then relayed to the internal service with only what that service needs: the user id,
the profile, the display name and the service's own bearer token. Identity headers sent by clients are never
passed on.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator
from urllib.parse import quote

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse

from . import config as config_mod
from . import extensions as extensions_mod
from . import backup, maintenance
from .access import Access
from .auth import Authenticator, Identity, KeySource
from .config import PROFILES, Config, Route
from .limits import Chosen, Limiter, Refusal
from .releases import Releases
from .sessions import SessionMiddleware, Sessions
from .texts import T
from .updates import Apk

logger = logging.getLogger("airanis.gateway")

# Request headers passed to services; everything else (cookies, Authorization, X-Airanis-*) is dropped.
FORWARD_REQUEST = ("accept", "content-type", "content-disposition", "if-none-match", "if-modified-since", "range",
                   "x-airanis-filename", "x-airanis-version", "x-airanis-vault", "x-airanis-source")
DROP_RESPONSE = {"connection", "keep-alive", "transfer-encoding", "content-length", "content-encoding", "upgrade",
                 "proxy-authenticate", "proxy-authorization", "te", "trailer", "set-cookie"}
MEMORY_NAME = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,59}$")
MEMORY_SEGMENT = re.compile(r"(^|/)memories/([^/?]+)")


def memory_scope(user_id: str) -> str:
    """Short, stable prefix of a user's memories (collection names are limited to 63 characters). Never derived
    from the display name, so renaming someone does not move their memories."""
    canonical = user_id.split(":", 1)[1] if ":" in user_id else user_id
    return "u" + hashlib.sha256(f"{user_id}:{canonical}".encode()).hexdigest()[:10]


SHARED_MEMORY = re.compile(r"^group\.([A-Za-z0-9_-]{1,40})\.(.+)$")


def group_scope(group: str) -> str:
    """Prefix of the memories a group shares: never the same as a user's ("u…")."""
    return "g" + hashlib.sha256(f"group:{group}".encode()).hexdigest()[:10]


def scoped_memory(user_id: str, name: str, groups: list[str] | None = None, shared: list[str] | None = None) -> str:
    """The user's own memory, or "group.<group>.<name>": the memory a group shares, for its members only, when the
    group is listed in [memory] shared_groups."""
    m = SHARED_MEMORY.fullmatch(name)
    if m:
        group, rest = m.groups()
        if group not in (shared or []) or group not in (groups or []):
            raise HTTPException(403, T("route.forbidden"))
        if not MEMORY_NAME.fullmatch(rest):
            raise HTTPException(400, T("route.bad_memory"))
        return f"{group_scope(group)}_{rest}"
    if not MEMORY_NAME.fullmatch(name):
        raise HTTPException(400, T("route.bad_memory"))
    return f"{memory_scope(user_id)}_{name}"


def create_app(cfg: Config | None = None, keys: KeySource | None = None,
               transport: httpx.AsyncBaseTransport | None = None, extensions: dict | None = None,
               certificate=None) -> FastAPI:
    cfg = cfg or config_mod.load()
    T.configure(cfg.lang or None, cfg.texts_dirs or None)
    access = Access(cfg.access_settings)
    auth = Authenticator(cfg, keys, access)
    clients: dict[str, httpx.AsyncClient] = {}
    limiter = Limiter(cfg.limits, cfg.limits_state, cfg.limits_timezone)
    chosen_limits = Chosen(limiter, cfg.limits, cfg.limits_settings, cfg.routes, PROFILES)
    releases = Releases(cfg, transport)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        watch = asyncio.create_task(releases.watch()) if cfg.check_releases else None
        yield
        if watch:
            watch.cancel()
        for client in clients.values():
            await client.aclose()
        limiter.close()
        if sessions:
            sessions.close()

    app = FastAPI(title="Airanis Gateway", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    def client() -> httpx.AsyncClient:
        if "c" not in clients:
            # No proxy from the environment, but its certificates (SSL_CERT_FILE): a provider at home may have its own authority.
            clients["c"] = httpx.AsyncClient(transport=transport, follow_redirects=False, trust_env=False,
                                             verify=httpx.create_ssl_context(),
                                             timeout=httpx.Timeout(connect=10, read=cfg.timeout, write=cfg.timeout,
                                                                   pool=10))
        return clients["c"]

    sessions = Sessions(cfg, auth, client) if cfg.web_session.url else None
    if sessions:
        sessions.mount(app)
        app.add_middleware(SessionMiddleware, sessions=sessions)
    else:
        @app.api_route("/auth/session", methods=["GET", "POST", "DELETE"])
        @app.post("/auth/session/start")
        async def no_session() -> dict:
            raise HTTPException(404, T("session.off"))

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True}

    def client_id() -> str:
        return cfg.app.client_id or next(iter(cfg.oidc.audiences), "")

    @app.get("/app/sign-in")
    async def app_sign_in() -> dict:
        """Public, and only when [app] generic = true: what a generic app needs to sign in, once the person gives
        the server's address. Nothing else: the rest of the settings waits for a signed-in person (/app/config)."""
        if not cfg.app.generic:
            raise HTTPException(404, T("route.not_found"))
        return {"airanis": 1, "oidc": {"issuer": cfg.oidc.issuer, "client_id": client_id(),
                                       "device_client_id": cfg.app.device_client_id, "scopes": cfg.app.scopes}}

    @app.get("/app/config")
    async def app_config(request: Request) -> dict:
        """The installation's settings for the apps, for a signed-in person only (memory names, groups, panels),
        and only when [app] generic = true, like /app/sign-in: an app built for one server never asks."""
        if not cfg.app.generic:
            raise HTTPException(404, T("route.not_found"))
        auth(request)
        a = cfg.app
        return {"airanis": 1, "name": a.name,
                "oidc": {"issuer": cfg.oidc.issuer, "client_id": client_id(), "device_client_id": a.device_client_id,
                         "scopes": a.scopes},
                "profiles": {"admin_groups": cfg.profiles.admin_groups, "child_groups": cfg.profiles.child_groups},
                "memory": {"name": a.memory_name, "documents": a.documents_memory},
                "settings": {"tab": a.settings_tab, "path": a.settings_path},
                "look": {"coloured_icons": a.coloured_icons},
                "updates": {"path": "/app/android" if cfg.android_apk and a.android_package else "",
                            "package": a.android_package if cfg.android_apk else ""}}

    @app.get("/auth/me")
    async def me(request: Request) -> dict:
        who = auth(request)
        return {"id": who.user_id, "username": who.username, "name": who.name, "profile": who.profile,
                "groups": who.groups,
                "shared_memories": [g for g in who.groups if g in cfg.shared_memory_groups]}

    @app.get("/auth/limits")
    async def my_limits(request: Request) -> dict:
        """The limits that apply to the caller, and what they used of their quotas."""
        who = auth(request)
        return {"limits": limiter.state(who.user_id, who.profile)}

    def admin(request: Request) -> Identity:
        who = auth(request)
        if who.profile != "admin":
            raise HTTPException(403, T("route.forbidden"))
        return who

    maintenance.install(app, cfg, admin, client, releases, **({"certificate": certificate} if certificate else {}))

    @app.get("/admin/access")
    async def cut_access(request: Request) -> dict:
        """The people whose access is cut (access.py), for administrators."""
        admin(request)
        return access.shown()

    @app.put("/admin/access/{user_id:path}")
    async def set_access(user_id: str, request: Request) -> dict:
        who = admin(request)
        try:
            cut = (await request.json())["cut"]
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(400, "cut: true or false") from exc
        if not isinstance(cut, bool) or not user_id or len(user_id) > 200:
            raise HTTPException(400, "cut: true or false")
        if access.file is None:
            raise HTTPException(409, T("access.no_file"))
        if user_id == who.user_id:
            raise HTTPException(400, T("access.yourself"))
        access.set(user_id, cut, who.user_id)
        logger.warning("access of %s %s by %s", user_id, "cut" if cut else "given back", who.user_id)
        return {**access.shown(), "background": await tell_store(user_id, cut, who)}

    def service_headers(route, who: Identity) -> dict:
        """What a service is told of the person, with its own token."""
        headers = {cfg.user_header: who.user_id, cfg.profile_header: who.profile, cfg.name_header: quote(who.name[:120], safe="")}
        if route.token:
            headers["Authorization"] = f"Bearer {route.token}"
        return headers

    backup.install(app, cfg, auth, client, memory_scope, service_headers)

    async def tell_store(user_id: str, cut: bool, who: Identity) -> bool:
        route = next((r for r in cfg.routes if r.name == cfg.access_tell), None)
        if route is None:
            return False
        try:
            r = await client().put(f"{route.upstream}/admin/people/{quote(user_id, safe='')}/access", json={"cut": cut},
                                   headers=service_headers(route, who))
            return r.status_code == 200
        except httpx.HTTPError:
            return False

    def limits_admin(request: Request, change: bool = False) -> None:
        who = admin(request)
        if change:
            if not chosen_limits.file:
                raise HTTPException(409, T("limits.no_file"))
            logger.info("limits changed by %s", who.user_id)

    @app.get("/admin/limits")
    async def admin_limits(request: Request) -> dict:
        """The rules in force, for administrators; editable when the gateway has a file to keep them in."""
        limits_admin(request)
        return chosen_limits.shown()

    @app.put("/admin/limits")
    async def set_limits(request: Request) -> dict:
        limits_admin(request, change=True)
        try:
            body = await request.json()
            chosen_limits.set(body.get("rules") if isinstance(body, dict) else None)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:300]) from exc
        return chosen_limits.shown()

    @app.delete("/admin/limits")
    async def reset_limits(request: Request) -> dict:
        limits_admin(request, change=True)
        chosen_limits.reset()
        return chosen_limits.shown()

    apks = {"": Apk(cfg.android_apk)} if cfg.android_apk else {}
    apks.update({name: Apk(path) for name, path in cfg.android_apps.items() if path})

    def published(name: str):
        apk = apks.get(name)
        info = apk.info() if apk else None
        if info is None:
            raise HTTPException(404, T("updates.none"))
        return apk, info

    @app.get("/app/android/version")
    async def android_version(request: Request) -> dict:
        auth(request)
        return published("")[1]

    @app.get("/app/android/{name}/version")
    async def android_app_version(name: str, request: Request) -> dict:
        auth(request)
        return published(name)[1]

    @app.get("/app/android/apk")
    async def android_apk(request: Request) -> Response:
        return await android_app_apk("", request)

    @app.get("/app/android/{name}/apk")
    async def android_app_apk(name: str, request: Request) -> Response:
        auth(request)
        apk, info = published(name)
        return FileResponse(apk.path, media_type="application/vnd.android.package-archive",
                            filename=f"app-{info['versionName'] or info['versionCode']}.apk",
                            headers={"X-Apk-Sha256": info["sha256"], "Cache-Control": "private, no-store"})

    @app.get("/app/releases")
    async def new_versions(request: Request) -> dict:
        """New versions of the services and of the published app (releases.py): administrators only."""
        if auth(request).profile != "admin":
            raise HTTPException(403, T("route.forbidden"))
        return await releases.state(client())

    link_key = secrets.token_bytes(32)          # download links die with the process: the app asks again

    def link_token(name: str, expires: int) -> str:
        return f"{expires}.{hmac.new(link_key, f'{name}:{expires}'.encode(), hashlib.sha256).hexdigest()}"

    @app.get("/app/models")
    async def models(request: Request) -> dict:
        """The models offered to the apps, with their size (a phone's language model weighs gigabytes)."""
        auth(request)
        return {"items": [{"name": n, "size": os.path.getsize(p), "file": os.path.basename(p)}
                          for n, p in cfg.models.items() if os.path.isfile(p)]}

    @app.get("/app/models/{name}/link")
    async def model_link(name: str, request: Request) -> dict:
        """A link valid 24 h, for the phone's download manager: it keeps the URL it was given, and a sign-in token
        would expire long before gigabytes arrive."""
        auth(request)
        if name not in cfg.models:
            raise HTTPException(404, T("updates.none"))
        expires = int(time.time()) + 86400
        return {"url": f"/app/models/{name}?t={link_token(name, expires)}", "expires": expires}

    @app.get("/app/models/{name}")
    async def model(name: str, request: Request, t: str = "") -> Response:
        """A model the apps download once (the wake word's speech model, a language model…), from [updates.models]."""
        if t:
            expires, _, _ = t.partition(".")
            if not expires.isdigit() or int(expires) < time.time() or not hmac.compare_digest(t, link_token(name, int(expires))):
                raise HTTPException(401, T("auth.required"))
        else:
            auth(request)
        path = cfg.models.get(name)
        if not path or not os.path.isfile(path):
            raise HTTPException(404, T("updates.none"))
        kind = "application/zip" if path.endswith(".zip") else "application/octet-stream"
        return FileResponse(path, media_type=kind, filename=os.path.basename(path),
                            headers={"Cache-Control": "private, no-store"})

    # Routes of your own (extensions.py), before the relay that answers every other path.
    extensions_mod.mount(app, cfg, extensions_mod.load(cfg, extensions), auth, client)

    def find_route(path: str) -> Route | None:
        for route in cfg.routes:
            if path == route.prefix or path.startswith(route.prefix + "/"):
                return route
        return None

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    async def relay(request: Request, full_path: str) -> Response:
        path = "/" + full_path
        if any(part in (".", "..") for part in path.split("/")):
            return JSONResponse({"detail": T("route.not_found")}, 404)   # never climb out of a route
        route = find_route(path)
        if route is None:
            return static(path) if request.method in ("GET", "HEAD") else JSONResponse(
                {"detail": T("route.not_found")}, 404)
        subpath = subpath_asked = path[len(route.prefix):] or "/"
        who: Identity | None = None if route.anonymous else auth(request)
        if who is not None and not route.permits(who.profile, subpath):
            logger.warning("refused %s %s for %s (%s)", request.method, path, who.user_id, who.profile)
            raise HTTPException(403, T("route.forbidden"))
        length = int(request.headers.get("content-length") or 0)
        if length > cfg.max_body_bytes:
            raise HTTPException(413, T("route.too_large"))
        body = await request.body()
        if len(body) > cfg.max_body_bytes:
            raise HTTPException(413, T("route.too_large"))
        if route.scope_memories and who is not None:
            subpath = MEMORY_SEGMENT.sub(lambda m: f"{m.group(1)}memories/"
                                         f"{scoped_memory(who.user_id, m.group(2), who.groups, cfg.shared_memory_groups)}",
                                         subpath)
            body = scope_body(body, who)
        # Counted last: what was refused above costs nothing. Without sign-in, the address that asks is counted.
        taken = limiter.take(who.user_id if who else f"address:{request.client.host if request.client else ''}",
                             who.profile if who else "", route.name, subpath_asked, request.method)
        if isinstance(taken, Refusal):
            logger.warning("limit reached (%s) on %s for %s", taken.kind, route.name, who.user_id if who else "anonymous")
            return JSONResponse({"detail": T(f"limits.{taken.kind}", limit=taken.limit), "retry_after": taken.retry_after},
                                429, headers={"Retry-After": str(taken.retry_after)})
        headers = {k: request.headers[k] for k in FORWARD_REQUEST if k in request.headers}
        if route.token:
            headers["Authorization"] = f"Bearer {route.token}"
        if who is not None:
            headers[cfg.user_header] = who.user_id
            headers[cfg.profile_header] = who.profile
            headers[cfg.name_header] = quote(who.name[:120], safe="")   # ASCII only: services decode it
            headers[cfg.groups_header] = ",".join(quote(g[:80], safe="") for g in list(who.groups)[:50])
        url = route.upstream + subpath + (f"?{request.url.query}" if request.url.query else "")
        try:
            upstream = await client().send(client().build_request(request.method, url, headers=headers,
                                                                  content=body or None), stream=True)
        except httpx.HTTPError as exc:
            limiter.give_back(taken)
            logger.warning("route %s unreachable: %s", route.name, type(exc).__name__)
            raise HTTPException(502, T("route.upstream_down")) from exc
        out_headers = {k: v for k, v in upstream.headers.items() if k.lower() not in DROP_RESPONSE}

        async def stream() -> AsyncIterator[bytes]:
            try:
                async for chunk in upstream.aiter_bytes():   # decoded: content-encoding is dropped
                    yield chunk
            finally:
                await upstream.aclose()

        return StreamingResponse(stream(), status_code=upstream.status_code, headers=out_headers)

    def scope_body(body: bytes, who) -> bytes:
        """"memories": ["notes"] becomes the user's own ["u1a2b…_notes"], whatever the client sent; "shared":
        ["group.family.notes"], the memory the group shares ("g…_notes"), for its members only.

        Whatever the Content-Type says, or does not say: a service may read JSON without it, and a body left as it
        came would name someone else's memory."""
        if not body:
            return body
        try:
            payload = json.loads(body)
        except ValueError:
            return body
        if not isinstance(payload, dict):
            return body
        changed = False
        for key in ("memories", "shared"):
            if isinstance(payload.get(key), list):
                payload[key] = [scoped_memory(who.user_id, str(m), who.groups, cfg.shared_memory_groups) for m in payload[key]]
                changed = True
        return json.dumps(payload).encode() if changed else body

    def static(path: str) -> Response:
        if not cfg.static_dir:
            return JSONResponse({"detail": T("route.not_found")}, 404)
        root = Path(cfg.static_dir).resolve()
        target = (root / path.lstrip("/")).resolve()
        if root not in target.parents and target != root:
            return JSONResponse({"detail": T("route.not_found")}, 404)
        if target.is_file():
            return FileResponse(target)
        index = root / "index.html"          # single-page app: unknown paths open the app
        return FileResponse(index) if index.is_file() else JSONResponse({"detail": T("route.not_found")}, 404)

    return app
