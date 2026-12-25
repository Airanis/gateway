"""Browser sessions, for the web app: the gateway signs the person in and keeps their tokens; the browser only holds a
random session number in a cookie that no script can read (HttpOnly, Secure, SameSite=Strict, this host only).

    POST   /auth/session/start   {"url"}: the provider's page to open. PKCE verifier, state and nonce go in a second
                                 HttpOnly cookie, for ten minutes.
    POST   /auth/session         {"code", "state"}, brought back by the provider on [web_session] url: opens the session
    GET    /auth/session         {"signed_in", "user": {"username", "name", "profile", "groups"}}
    DELETE /auth/session         signs out; the refresh token is revoked at the provider when it offers it

A request with this cookie then counts as one carrying the person's ID token: same checks (auth.py), same rules. The
token is renewed here, once at a time for a session: providers such as Authelia change the refresh token each time and end
everything when an old one comes back.

Because a browser sends cookies by itself, a session is used only for requests made by the app's own pages: other sites,
neighbours on the same domain included, are refused.

Kept in SQLite: the number's hash, and the tokens sealed with a key made from the number. The file alone opens nothing.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Callable
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from .auth import SESSION_ERROR, SESSION_TOKEN, Authenticator, Identity
from .config import Config
from .texts import T

logger = logging.getLogger("airanis.gateway.sessions")

SIGN_IN_SECONDS = 600
RENEW_BEFORE = 60                                    # seconds before the ID token ends
USED_EVERY = 3600                                    # "last used" is written once an hour at most
SAFE = ("GET", "HEAD", "OPTIONS")


class Unreachable(Exception):
    """The provider did not answer, or not as it should: nothing says the session is over."""


class Refused(Exception):
    """The provider refused the code or the refresh token."""


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode()).digest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _claims(token: str) -> dict:
    """Read without checking: Authenticator checks the token at every request."""
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return {}


class Sessions:
    def __init__(self, cfg: Config, auth: Authenticator, client: Callable[[], httpx.AsyncClient]):
        self.cfg, self.web, self.auth, self.client = cfg, cfg.web_session, auth, client
        site = urlsplit(self.web.url)
        self.origin = f"{site.scheme}://{site.netloc}"
        self.secure = site.scheme == "https"
        prefix = "__Host-" if self.secure else ""    # the browser then refuses it from another host or without TLS
        self.cookie, self.sign_in_cookie = f"{prefix}airanis-session", f"{prefix}airanis-signin"
        if self.web.file:
            path = Path(self.web.file)
            path.parent.mkdir(parents=True, exist_ok=True)
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.db = sqlite3.connect(self.web.file or ":memory:", check_same_thread=False, isolation_level=None)
        self.db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, sealed BLOB NOT NULL, "
                        "created INTEGER NOT NULL, used INTEGER NOT NULL)")
        self.endpoints: dict | None = None
        self.renewals: dict[str, asyncio.Task] = {}

    def close(self) -> None:
        self.db.close()

    # The table ---------------------------------------------------------------------------------------------------

    @staticmethod
    def _id(number: str) -> str:
        return _digest("id:" + number).hex()

    @staticmethod
    def _seal(number: str) -> Fernet:
        return Fernet(base64.urlsafe_b64encode(_digest("key:" + number)))

    def _open(self, tokens: dict) -> str:
        now = int(time.time())
        self.db.execute("DELETE FROM sessions WHERE created < ? OR used < ?",
                        (now - self.web.max_days * 86400, now - self.web.idle_days * 86400))
        number = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)",
                        (self._id(number), self._seal(number).encrypt(json.dumps(tokens).encode()), now, now))
        return number

    def _read(self, number: str) -> dict | None:
        row = self.db.execute("SELECT sealed, created, used FROM sessions WHERE id = ?", (self._id(number),)).fetchone()
        if row is None:
            return None
        now = int(time.time())
        if row[1] < now - self.web.max_days * 86400 or row[2] < now - self.web.idle_days * 86400:
            self._delete(number)
            return None
        if row[2] < now - USED_EVERY:
            self.db.execute("UPDATE sessions SET used = ? WHERE id = ?", (now, self._id(number)))
        return json.loads(self._seal(number).decrypt(row[0]))

    def _write(self, number: str, tokens: dict) -> bool:
        """False when the person signed out meanwhile: the session does not come back."""
        return self.db.execute("UPDATE sessions SET sealed = ? WHERE id = ?",
                               (self._seal(number).encrypt(json.dumps(tokens).encode()), self._id(number))).rowcount == 1

    def _delete(self, number: str) -> None:
        self.db.execute("DELETE FROM sessions WHERE id = ?", (self._id(number),))

    # The provider --------------------------------------------------------------------------------------------------

    async def _endpoints(self) -> dict:
        if self.endpoints is None:
            w = self.web
            found = {"authorization": w.authorization_endpoint, "token": w.token_endpoint, "revocation": w.revocation_endpoint}
            if not (found["authorization"] and found["token"]):
                issuer = self.cfg.oidc.issuer.rstrip("/")
                try:
                    r = await self.client().get(f"{issuer}/.well-known/openid-configuration", timeout=15)
                    r.raise_for_status()
                    d = r.json()
                    if str(d["issuer"]).rstrip("/") != issuer:
                        raise ValueError("another issuer")
                    found = {"authorization": found["authorization"] or d["authorization_endpoint"],
                             "token": found["token"] or d["token_endpoint"],
                             "revocation": found["revocation"] or d.get("revocation_endpoint", "")}
                except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                    raise Unreachable(f"discovery: {type(exc).__name__}") from exc
            self.endpoints = found
        return self.endpoints

    async def _ask(self, url: str, form: dict) -> httpx.Response:
        w = self.web
        try:
            if w.client_secret:
                return await self.client().post(url, data=form, auth=(w.client_id, w.client_secret), timeout=30)
            return await self.client().post(url, data={"client_id": w.client_id, **form}, timeout=30)
        except httpx.HTTPError as exc:
            raise Unreachable(type(exc).__name__) from exc

    async def _tokens(self, form: dict) -> dict:
        r = await self._ask((await self._endpoints())["token"], form)
        try:
            j = r.json()
        except ValueError:
            j = None
        if not isinstance(j, dict):
            raise Unreachable(f"HTTP {r.status_code}")
        if r.status_code >= 400:
            if j.get("error") == "invalid_grant":
                raise Refused()
            raise Unreachable(f"HTTP {r.status_code} {str(j.get('error', ''))[:60]}")   # our settings, or its trouble
        return j

    async def _revoke(self, refresh_token: str) -> None:
        try:
            url = (await self._endpoints())["revocation"]
            if url and refresh_token:
                await self._ask(url, {"token": refresh_token, "token_type_hint": "refresh_token"})
        except Unreachable as exc:
            logger.warning("a refresh token could not be revoked (%s)", exc)

    # A session's token ---------------------------------------------------------------------------------------------

    async def token(self, number: str) -> str | None:
        """The session's ID token, renewed when it is about to end; None when the session is over."""
        tokens = self._read(number)
        if tokens is None:
            return None
        ends = _claims(tokens["id_token"]).get("exp", 0)
        if ends > time.time() + RENEW_BEFORE:
            return tokens["id_token"]
        key = self._id(number)
        task = self.renewals.get(key)
        if task is None:
            task = self.renewals[key] = asyncio.create_task(self._renew(number, tokens))
            task.add_done_callback(lambda _: self.renewals.pop(key, None))
        try:
            return await asyncio.shield(task)        # a browser that leaves does not lose the new refresh token
        except Unreachable as exc:
            logger.warning("a session could not be renewed (%s)", exc)
            if ends > time.time():
                return tokens["id_token"]
            raise

    async def _renew(self, number: str, tokens: dict) -> str | None:
        new = None
        if tokens.get("refresh_token"):
            try:
                new = await self._tokens({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
            except Refused:
                pass
        before, after = _claims(tokens["id_token"]), _claims(str((new or {}).get("id_token") or ""))
        if after.get("exp", 0) <= time.time() or after.get("sub") != before.get("sub"):
            self._delete(number)
            return None
        kept = {"id_token": new["id_token"], "refresh_token": new.get("refresh_token") or tokens["refresh_token"]}
        if not self._write(number, kept):
            await self._revoke(kept["refresh_token"])
            return None
        return kept["id_token"]

    def from_the_app(self, request: Request) -> bool:
        """Made by a page of the app, as the browser says (no script can write these headers)."""
        if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            return False
        return request.method in SAFE or request.headers.get("origin", "") == self.origin

    async def attach(self, request: Request) -> None:
        """Leaves the session's token, or why there is none, where Authenticator looks when no token was sent."""
        number = request.cookies.get(self.cookie)
        if not number or request.headers.get("authorization"):
            return
        if not self.from_the_app(request):
            request.scope[SESSION_ERROR] = (403, T("session.elsewhere"))
            return
        try:
            request.scope[SESSION_TOKEN] = await self.token(number)
        except Unreachable:
            request.scope[SESSION_ERROR] = (503, T("session.unreachable"))

    # Routes --------------------------------------------------------------------------------------------------------

    def _set(self, response: Response, name: str, value: str, seconds: int) -> None:
        response.set_cookie(name, value, max_age=seconds, path="/", secure=self.secure, httponly=True, samesite="strict")

    def _shown(self, who: Identity) -> dict:
        return {"signed_in": True, "user": {"username": who.username, "name": who.name, "profile": who.profile,
                                            "groups": who.groups}}

    def _answer(self, body: dict) -> JSONResponse:
        return JSONResponse(body, headers={"Cache-Control": "no-store"})

    def _only_the_app(self, request: Request) -> None:
        if not self.from_the_app(request):
            raise HTTPException(403, T("session.elsewhere"))

    def mount(self, app: FastAPI) -> None:
        @app.post("/auth/session/start")
        async def start(request: Request) -> Response:
            self._only_the_app(request)
            try:
                page = (await self._endpoints())["authorization"]
            except Unreachable as exc:
                logger.warning("sign-in: %s", exc)
                raise HTTPException(503, T("session.unreachable")) from exc
            state, nonce, verifier = secrets.token_urlsafe(16), secrets.token_urlsafe(16), secrets.token_urlsafe(48)
            query = urlencode({"response_type": "code", "client_id": self.web.client_id, "redirect_uri": self.web.url,
                               "scope": self.web.scopes, "state": state, "nonce": nonce,
                               "code_challenge": _b64(_digest(verifier)), "code_challenge_method": "S256"})
            response = self._answer({"url": page + ("&" if "?" in page else "?") + query})
            self._set(response, self.sign_in_cookie, f"{state}.{nonce}.{verifier}", SIGN_IN_SECONDS)
            return response

        @app.post("/auth/session")
        async def complete(request: Request) -> Response:
            self._only_the_app(request)
            try:
                body = await request.json()
                code, state = str(body["code"]), str(body["state"])
            except (ValueError, KeyError, TypeError) as exc:
                raise HTTPException(400, T("session.refused")) from exc
            asked = request.cookies.get(self.sign_in_cookie, "").split(".")
            if len(asked) != 3 or not hmac.compare_digest(asked[0].encode(), state.encode()):
                raise HTTPException(400, T("session.refused"))
            try:
                got = await self._tokens({"grant_type": "authorization_code", "code": code, "redirect_uri": self.web.url,
                                          "code_verifier": asked[2]})
            except Refused as exc:
                raise HTTPException(400, T("session.refused")) from exc
            except Unreachable as exc:
                logger.warning("sign-in: %s", exc)
                raise HTTPException(503, T("session.unreachable")) from exc
            tokens = {"id_token": str(got.get("id_token") or ""), "refresh_token": str(got.get("refresh_token") or "")}
            who = self.auth.from_token(tokens["id_token"])          # signature, issuer, profile, second factor, access
            claims = _claims(tokens["id_token"])
            aud = claims.get("aud")
            if (not hmac.compare_digest(str(claims.get("nonce", "")).encode(), asked[1].encode())
                    or self.web.client_id not in (aud if isinstance(aud, list) else [aud])):
                raise HTTPException(400, T("session.refused"))
            if old := request.cookies.get(self.cookie):
                self._delete(old)
            response = self._answer(self._shown(who))
            self._set(response, self.cookie, self._open(tokens), self.web.max_days * 86400)
            self._set(response, self.sign_in_cookie, "", 0)
            return response

        @app.get("/auth/session")
        async def session(request: Request) -> Response:
            try:
                return self._answer(self._shown(self.auth(request)))
            except HTTPException as exc:
                if exc.status_code != 401:
                    raise
                return self._answer({"signed_in": False})

        @app.delete("/auth/session")
        async def sign_out(request: Request) -> Response:
            self._only_the_app(request)
            if number := request.cookies.get(self.cookie):
                if renewal := self.renewals.get(self._id(number)):
                    await asyncio.wait([renewal])
                tokens = self._read(number)
                self._delete(number)
                if tokens:
                    await self._revoke(tokens["refresh_token"])
            response = self._answer({"signed_in": False})
            self._set(response, self.cookie, "", 0)
            return response


class SessionMiddleware:
    """Before every request (plain ASGI: answers are streamed for minutes)."""
    def __init__(self, app, sessions: Sessions):
        self.app, self.sessions = app, sessions

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            await self.sessions.attach(Request(scope))
        await self.app(scope, receive, send)
