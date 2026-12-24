"""Whose access an administrator cut, from the apps.

A sign-in provider may go on renewing the session of an account disabled there, for weeks: the gateway, which every
request goes through, refuses the person at once whatever their token says.

    GET /admin/access                {"editable", "cut": [{"id", "at", "by"}]}
    PUT /admin/access/{user id}      {"cut": true | false}: also said to the store (route `tell`), which then stops
                                     what runs without a request (scheduled tasks, mail, notifications). "background":
                                     false in the answer when the store could not be told: ask again.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path


class Access:
    def __init__(self, file: str):
        self.file = Path(file) if file else None
        self._lock = threading.Lock()
        # Unreadable: the gateway does not start, rather than let everyone in again.
        self.cut: dict[str, dict] = json.loads(self.file.read_text())["cut"] if self.file and self.file.is_file() else {}

    def allows(self, user_id: str) -> bool:
        return user_id not in self.cut

    def shown(self) -> dict:
        return {"editable": self.file is not None, "cut": [{"id": u, **v} for u, v in self.cut.items()]}

    def set(self, user_id: str, cut: bool, by: str) -> None:
        with self._lock:
            now = {u: v for u, v in self.cut.items() if u != user_id}
            if cut:
                now[user_id] = self.cut.get(user_id) or {"at": int(time.time() * 1000), "by": by}
            self.file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.file.with_suffix(".tmp")
            tmp.write_text(json.dumps({"cut": now}, ensure_ascii=False, indent=1))
            os.replace(tmp, self.file)
            self.cut = now                      # replaced, never changed in place: others are reading it
