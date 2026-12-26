"""A person's whole account in one encrypted file: what the store keeps (chats, projects, tasks, notes, files, the vault
under its own code) and their memories. The person chooses its password; without it nobody opens the file, the
administrator neither.

    POST /auth/backup {password}      -> the file, made as it is sent (a large account takes minutes, not memory)
    PUT  /auth/backup                 <- the file, X-Airanis-Password (percent-encoded): brings back what is missing
                                         -> {restored, kept, files, vault, memories}

The file: "AIRSRV1\\n", 16 bytes of salt, the rounds of PBKDF2-SHA256 (4 bytes), then a zip in pieces of 1 MB, each its
length (4 bytes, negative for the last one) and AES-256-GCM (nonce: the piece's number and "last"; the head is
authenticated). The Android app's backups without a server are made the same way, under another name. A piece changed,
moved or missing is refused, and the whole file is checked before anything is restored.

Memories are kept under the person's own names for them ("chat"), so a backup also goes to another server, or to a new
account on this one. Not in it: what others shared, the settings of the server, its models.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import struct
import tempfile
import time
import zipfile
from pathlib import Path
from typing import AsyncIterator, Callable
from urllib.parse import quote, unquote

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from .texts import T

logger = logging.getLogger("airanis.gateway.backup")

MAGIC, PIECE, ROUNDS, FORMAT = b"AIRSRV1\n", 1 << 20, 600_000, 1
MIN_PASSWORD = 8
NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,59}")      # a memory, as the gateway accepts it (app.py)
PAGE = 200
AT_ONCE = 2                    # of all the people: it reads everything they have


def key_of(password: str, salt: bytes, rounds: int) -> bytes:
    return PBKDF2HMAC(SHA256(), 32, salt, rounds).derive(password.encode())


def _nonce(n: int, last: bool) -> bytes:
    return struct.pack(">qi", n, int(last))


class Sealer:
    """Bytes in, encrypted pieces out."""
    def __init__(self, key: bytes, head: bytes):
        self.aes, self.head, self.buf, self.n = AESGCM(key), head, bytearray(), 0

    def _piece(self, last: bool) -> bytes:
        size = min(len(self.buf), PIECE)
        sealed = self.aes.encrypt(_nonce(self.n, last), bytes(self.buf[:size]), self.head)
        del self.buf[:size]
        self.n += 1
        return struct.pack(">i", -len(sealed) if last else len(sealed)) + sealed

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = []
        while len(self.buf) > PIECE:              # never the last one: it says so
            out.append(self._piece(False))
        return b"".join(out)

    def end(self) -> bytes:
        return self._piece(True)


def open_file(source: Path, target: Path, password: str) -> None:
    """Decrypts [source] into [target]; ValueError when the password is wrong or the file is damaged or cut."""
    with open(source, "rb") as f, open(target, "wb") as out:
        head = f.read(28)
        if len(head) < 28 or not head.startswith(MAGIC):
            raise NotImplementedError("not a backup")
        rounds = struct.unpack(">I", head[24:])[0]
        if not 100_000 <= rounds <= 10_000_000:
            raise ValueError("rounds")
        aes, n = AESGCM(key_of(password, head[8:24], rounds)), 0
        while True:
            size = f.read(4)
            if len(size) < 4:
                raise ValueError("cut")
            length = struct.unpack(">i", size)[0]
            last, length = length < 0, abs(length)
            if not 16 <= length <= PIECE + 16:
                raise ValueError("piece")
            try:
                out.write(aes.decrypt(_nonce(n, last), f.read(length), head))
            except InvalidTag as exc:
                raise ValueError("password or damage") from exc
            n += 1
            if last:
                if f.read(1):
                    raise ValueError("more after the end")
                return


class _Pipe:
    """Where zipfile writes: what it wrote is taken as it goes."""
    def __init__(self):
        self.data = bytearray()

    def write(self, b) -> int:
        self.data += b
        return len(b)

    def flush(self) -> None:
        pass

    def take(self) -> bytes:
        out = bytes(self.data)
        self.data.clear()
        return out


def install(app: FastAPI, cfg, auth: Callable, client: Callable, scope: Callable[[str], str], headers_for: Callable) -> None:
    working: dict[str, float] = {}          # person -> since when

    def route(name: str):
        return next((r for r in cfg.routes if r.name == name), None)

    def routes_of(who):
        """The store's route and the memory's, each as far as the person may use it (a child often has no memory)."""
        st, mem = route(cfg.backup.store), route(cfg.backup.memory)
        if st is None or not cfg.backup.enabled or not st.permits(who.profile, "/backup"):
            raise HTTPException(404, T("backup.off"))
        return st, mem if mem is not None and mem.permits(who.profile, "/memories/x/backup") else None

    class turn:
        """One backup or restore at a time for a person, [AT_ONCE] for everybody."""
        def __init__(self, who: str):
            self.who = who

        async def __aenter__(self):
            now = time.monotonic()
            for who, since in list(working.items()):        # an app gone before the first byte leaves its turn behind
                if now - since > 3600:
                    del working[who]
            if self.who in working or len(working) >= AT_ONCE:
                raise HTTPException(429, T("backup.busy"), headers={"Retry-After": "60"})
            working[self.who] = now

        async def __aexit__(self, *_):
            working.pop(self.who, None)

    async def names(who, r) -> list[str]:
        """The person's memories, under the names the apps give them. Never the list of everybody's."""
        if r is None:
            return []
        a = await client().get(f"{r.upstream}/memories", headers=headers_for(r, who))
        a.raise_for_status()
        mine = scope(who.user_id) + "_"
        return sorted(n[len(mine):] for n in a.json()["memories"] if n.startswith(mine))

    @app.post("/auth/backup")
    async def make(request: Request) -> StreamingResponse:
        who = auth(request)
        st, mem = routes_of(who)
        try:
            password = (await request.json())["password"]
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(400, T("backup.password")) from exc
        if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= 1000:
            raise HTTPException(400, T("backup.password"))
        mine = turn(who.user_id)
        await mine.__aenter__()
        upstream = None
        try:
            # What can fail fails now, while it can still be said.
            memories = await names(who, mem)
            upstream = await client().send(client().build_request("GET", f"{st.upstream}/backup", headers=headers_for(st, who),
                                                                  timeout=httpx.Timeout(30, read=1800)), stream=True)
            upstream.raise_for_status()
            salt = os.urandom(16)
            head = MAGIC + salt + struct.pack(">I", ROUNDS)
            sealer = Sealer(await run_in_threadpool(key_of, password, salt, ROUNDS), head)
        except BaseException as exc:
            if upstream is not None:
                await upstream.aclose()
            await mine.__aexit__()
            if isinstance(exc, httpx.HTTPError):
                logger.warning("backup of %s: %s", who.user_id, type(exc).__name__)
                raise HTTPException(502, T("route.upstream_down")) from exc
            raise

        async def pieces() -> AsyncIterator[bytes]:
            pipe = _Pipe()
            try:
                yield head
                with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED) as z:
                    z.writestr("about.json", json.dumps({"format": FORMAT, "at": int(time.time()), "memories": memories}))
                    with z.open(zipfile.ZipInfo("store.zip"), "w", force_zip64=True) as entry:     # stored: a zip already
                        async for chunk in upstream.aiter_bytes(PIECE):
                            entry.write(chunk)
                            if out := sealer.feed(pipe.take()):
                                yield out
                    for n, name in enumerate(memories):
                        offset, page = 0, 0
                        while offset is not None:
                            a = await client().get(f"{mem.upstream}/memories/{scope(who.user_id)}_{quote(name)}/backup",
                                                   params={"limit": PAGE, "offset": offset}, headers=headers_for(mem, who))
                            a.raise_for_status()
                            part = a.json()
                            for item in part["items"]:
                                if item["meta"].get("kind") == "document":
                                    f = await client().get(f"{mem.upstream}/memories/{scope(who.user_id)}_{quote(name)}/items/"
                                                           f"{quote(item['id'], safe='')}/file", headers=headers_for(mem, who))
                                    if f.status_code == 200:
                                        item["file_base64"] = base64.b64encode(f.content).decode()
                            z.writestr(f"memory/{n}/{page}.json", json.dumps(part, ensure_ascii=False))
                            offset, page = part["next"], page + 1
                            if out := sealer.feed(pipe.take()):
                                yield out
                if out := sealer.feed(pipe.take()):
                    yield out
                yield sealer.end()
                logger.info("backup made for %s", who.user_id)
            finally:
                # Cut on the way (a service that stops, an app that closes): the last piece is missing, the file is refused.
                await upstream.aclose()
                await mine.__aexit__()

        name = time.strftime("airanis-%Y-%m-%d.airanis-backup")
        return StreamingResponse(pieces(), media_type="application/octet-stream",
                                 headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.put("/auth/backup")
    async def restore(request: Request) -> dict:
        who = auth(request)
        st, mem = routes_of(who)
        password = unquote(request.headers.get("x-airanis-password", ""))
        if not password:
            raise HTTPException(400, T("backup.password"))
        async with turn(who.user_id):
            folder = Path(tempfile.mkdtemp(prefix="airanis-restore-"))
            try:
                size = 0
                with open(folder / "sent", "wb") as f:
                    async for chunk in request.stream():
                        size += len(chunk)
                        if size > cfg.backup.max_bytes or shutil.disk_usage(folder).free < 2 * size + 500_000_000:
                            raise HTTPException(413, T("route.too_large"))
                        await run_in_threadpool(f.write, chunk)
                try:
                    await run_in_threadpool(open_file, folder / "sent", folder / "zip", password)
                except NotImplementedError as exc:
                    raise HTTPException(400, T("backup.not_one")) from exc
                except ValueError as exc:
                    raise HTTPException(400, T("backup.refused")) from exc
                (folder / "sent").unlink()
                return await put_back(who, st, mem, folder)
            except httpx.HTTPError as exc:
                logger.warning("restore for %s: %s", who.user_id, type(exc).__name__)
                raise HTTPException(502, T("backup.half")) from exc
            finally:
                await run_in_threadpool(shutil.rmtree, folder, True)

    async def put_back(who, st, mem, folder: Path) -> dict:
        try:
            z = zipfile.ZipFile(folder / "zip")
            about = json.loads(z.read("about.json"))
            memories = [str(n) for n in about["memories"]]
            if about["format"] != FORMAT or not all(NAME.fullmatch(n) for n in memories):
                raise ValueError("format")
        except (ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
            raise HTTPException(400, T("backup.not_one")) from exc
        with z:
            def unpack() -> None:
                with z.open("store.zip") as src, open(folder / "store.zip", "wb") as dst:
                    shutil.copyfileobj(src, dst, PIECE)
            await run_in_threadpool(unpack)

            async def sent() -> AsyncIterator[bytes]:
                with open(folder / "store.zip", "rb") as f:
                    while chunk := await run_in_threadpool(f.read, PIECE):
                        yield chunk
            a = await client().put(f"{st.upstream}/backup", content=sent(), headers=headers_for(st, who), timeout=httpx.Timeout(30, read=1800, write=300))
            if a.status_code != 200:
                raise HTTPException(a.status_code if a.status_code in (400, 507) else 502, T("backup.no_room" if a.status_code == 507 else "backup.half"))
            out = {**a.json(), "memories": 0}
            if mem is None:
                return out
            for part in sorted(n for n in z.namelist() if n.startswith("memory/")):
                page = json.loads(await run_in_threadpool(z.read, part))
                try:
                    name = memories[int(part.split("/")[1])]
                except (ValueError, IndexError) as exc:
                    raise HTTPException(400, T("backup.not_one")) from exc
                scoped = f"{scope(who.user_id)}_{name}"
                # Documents carry their file: a few at a time.
                for k in range(0, max(1, len(page["items"])), 25):
                    m = await client().post(f"{mem.upstream}/memories/{scoped}/restore", headers=headers_for(mem, who),
                                            json={"items": page["items"][k:k + 25], "exclusions": page["exclusions"] if k == 0 else []},
                                            timeout=httpx.Timeout(30, read=600, write=300))
                    m.raise_for_status()
                    out["memories"] += m.json()["restored"]
            logger.info("backup restored for %s: %s", who.user_id, out)
            return out
