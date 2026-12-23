"""Updates of the Android app from within the app.

The gateway serves one APK file to every signed-in person ([updates] android_apk in gateway.toml):

  GET /app/android/version  -> {versionCode, versionName, sha256, size}
  GET /app/android/apk      -> the file

The version is read from the APK's binary manifest, the SHA-256 computed here; both are kept while the file's date and
size do not change. Publishing an update is copying the new APK over the file.
"""
from __future__ import annotations

import hashlib
import struct
import threading
import zipfile
from pathlib import Path


def _string(pool: bytes, i: int, utf8: bool, starts: list[int]) -> str:
    o = starts[i]
    if utf8:
        n = pool[o]; o += 2 if n & 0x80 else 1           # length in characters (unused)
        n = pool[o]; o += 1
        if n & 0x80:
            n = ((n & 0x7F) << 8) | pool[o]; o += 1
        return pool[o:o + n].decode("utf-8", "replace")
    n = struct.unpack_from("<H", pool, o)[0]; o += 2
    if n & 0x8000:
        n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", pool, o)[0]; o += 2
    return pool[o:o + 2 * n].decode("utf-16-le", "replace")


def manifest_version(axml: bytes) -> tuple[int, str]:
    """versionCode and versionName of the <manifest> element of a binary AndroidManifest.xml (AXML)."""
    strings: list[str] = []
    o = 8
    while o + 8 <= len(axml):
        kind, header, size = struct.unpack_from("<HHI", axml, o)
        if kind == 0x0001:                                    # string pool
            count, _, flags, strings_start, _ = struct.unpack_from("<IIIII", axml, o + 8)
            starts = list(struct.unpack_from(f"<{count}I", axml, o + header))
            pool = axml[o + strings_start:o + size]
            strings = [_string(pool, i, bool(flags & 0x100), starts) for i in range(count)]
        elif kind == 0x0102:                                  # start of an element
            name = struct.unpack_from("<I", axml, o + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", axml, o + 24)
            if strings[name] == "manifest":
                code, version = None, ""
                for k in range(attr_count):
                    a = o + 16 + attr_start + k * attr_size
                    _, attr, raw, _, _, value_type, data = struct.unpack_from("<IIIHBBI", axml, a)
                    if strings[attr] == "versionCode":
                        code = data
                    elif strings[attr] == "versionName":
                        version = strings[raw] if raw != 0xFFFFFFFF else (strings[data] if value_type == 3 else "")
                if code is None:
                    break
                return code, version
        o += size or 8
    raise ValueError("no versionCode in the manifest")


class Apk:
    def __init__(self, path: str):
        self.path = Path(path)
        self._key: tuple | None = None
        self._info: dict = {}
        self._lock = threading.Lock()

    def info(self) -> dict | None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        key = (st.st_mtime_ns, st.st_size)
        with self._lock:
            if key != self._key:
                with zipfile.ZipFile(self.path) as z:
                    code, name = manifest_version(z.read("AndroidManifest.xml"))
                h = hashlib.sha256()
                with self.path.open("rb") as f:
                    for block in iter(lambda: f.read(1 << 20), b""):
                        h.update(block)
                self._key, self._info = key, {"versionCode": code, "versionName": name, "sha256": h.hexdigest(),
                                              "size": st.st_size}
            return dict(self._info)
