"""Limits: so many requests a minute, a quota a day or a month, for each person, on the routes you choose ([limits]).

The minute is a sliding window kept in memory; quotas are counted in a small SQLite file (`state`), so that they
survive a restart. Only counters are written: a rule, a person's id, a period, a number.
"""
from __future__ import annotations

import logging
import math
import re
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo

logger = logging.getLogger("airanis.gateway.limits")


@dataclass
class Rule:
    name: str
    route: str = ""                                  # a route's name; empty = every route
    paths: list[str] = field(default_factory=list)   # regular expressions after the prefix; empty = every path
    methods: list[str] = field(default_factory=list) # e.g. ["POST"]; empty = every method
    profiles: list[str] = field(default_factory=list)    # empty = every profile
    per_minute: int = 0                              # 0 = no limit
    per_day: int = 0
    per_month: int = 0

    def __post_init__(self) -> None:
        self._paths = [re.compile(p) for p in self.paths]
        self.methods = [m.upper() for m in self.methods]
        for key in ("per_minute", "per_day", "per_month"):
            value = getattr(self, key)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"limit {self.name}: {key} must be a whole number, 0 or more")
        if not (self.per_minute or self.per_day or self.per_month):
            raise ValueError(f"limit {self.name}: set per_minute, per_day or per_month")

    def applies(self, route: str, path: str, method: str, profile: str) -> bool:
        return (not self.route or self.route == route) and (not self.methods or method in self.methods) \
            and (not self.profiles or profile in self.profiles) \
            and (not self._paths or any(p.search(path) for p in self._paths))


@dataclass
class Refusal:
    kind: str                                        # "minute", "day" or "month"
    limit: int
    retry_after: int                                 # seconds


@dataclass
class Taken:
    """What an accepted request counted for, to give it back when the service never answered."""
    person: str = ""
    quotas: list[tuple[str, str]] = field(default_factory=list)     # (rule, period)


class Limiter:
    def __init__(self, rules: list[Rule], state: str = "", zone: str = "", clock=time.time):
        names = [r.name for r in rules]
        if len(set(names)) != len(names):
            raise ValueError("limits: two rules have the same name")
        self.rules, self.clock = rules, clock
        self.zone: tzinfo | None = ZoneInfo(zone) if zone else None      # None: the machine's
        self._recent: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()
        self._swept = 0.0
        self._db: sqlite3.Connection | None = None
        if any(r.per_day or r.per_month for r in rules):
            if state:
                Path(state).parent.mkdir(parents=True, exist_ok=True)
            else:
                logger.warning("[limits] state is not set: daily and monthly counts start again at each restart")
            self._db = sqlite3.connect(state or ":memory:", check_same_thread=False, timeout=5)
            self._db.execute("CREATE TABLE IF NOT EXISTS quota (rule TEXT, person TEXT, period TEXT, used INTEGER NOT NULL, "
                             "PRIMARY KEY (rule, person, period))")
            self._db.commit()

    def _periods(self) -> dict[str, tuple[str, int]]:
        """The current day and month, each with the seconds left in it."""
        now = datetime.fromtimestamp(self.clock(), timezone.utc).astimezone(self.zone)
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        day = midnight + timedelta(days=1)
        month = (midnight.replace(day=1) + timedelta(days=32)).replace(day=1)

        def left(end: datetime) -> int:
            # Through UTC: a day of 23 or 25 hours is counted right.
            wall = end.replace(tzinfo=None)
            end = wall.replace(tzinfo=self.zone) if self.zone else wall.astimezone()
            return max(1, math.ceil(end.timestamp() - self.clock()))
        return {"day": (now.strftime("%Y-%m-%d"), left(day)), "month": (now.strftime("%Y-%m"), left(month))}

    def _used(self, rule: str, person: str, period: str) -> int:
        row = self._db.execute("SELECT used FROM quota WHERE rule=? AND person=? AND period=?", (rule, person, period)).fetchone()
        return row[0] if row else 0

    def _sweep(self, now: float, periods: dict) -> None:
        """Every hour: people no longer seen leave the memory, past periods leave the file."""
        if now - self._swept < 3600:
            return
        self._swept = now
        for key in [k for k, times in self._recent.items() if not times or times[-1] <= now - 60]:
            del self._recent[key]
        if self._db:
            self._db.execute("DELETE FROM quota WHERE period NOT IN (?, ?)", (periods["day"][0], periods["month"][0]))
            self._db.commit()

    def take(self, person: str, profile: str, route: str, path: str, method: str) -> Taken | Refusal:
        """Counts a request, or says why it is refused; a refused request counts for nothing."""
        rules = [r for r in self.rules if r.applies(route, path, method, profile)]
        if not rules:
            return Taken()
        with self._lock:
            now, periods = self.clock(), self._periods()
            self._sweep(now, periods)
            refusals = []
            for rule in rules:
                if rule.per_minute:
                    times = self._recent.setdefault((rule.name, person), deque())
                    while times and times[0] <= now - 60:
                        times.popleft()
                    if len(times) >= rule.per_minute:
                        refusals.append(Refusal("minute", rule.per_minute, max(1, math.ceil(times[0] + 60 - now))))
                for kind, limit in (("day", rule.per_day), ("month", rule.per_month)):
                    period, left = periods[kind]
                    if limit and self._used(rule.name, person, period) >= limit:
                        refusals.append(Refusal(kind, limit, left))
            if refusals:
                return max(refusals, key=lambda r: r.retry_after)
            taken = Taken(person)
            for rule in rules:
                if rule.per_minute:
                    self._recent[(rule.name, person)].append(now)
                taken.quotas += [(rule.name, periods[kind][0]) for kind, limit in (("day", rule.per_day), ("month", rule.per_month)) if limit]
            self._add(person, taken.quotas, 1)
            return taken

    def _add(self, person: str, quotas: list[tuple[str, str]], n: int) -> None:
        if not quotas:
            return
        self._db.executemany("INSERT INTO quota VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET used = max(0, used + ?)",
                             [(rule, person, period, max(0, n), n) for rule, period in quotas])
        self._db.commit()

    def give_back(self, taken: Taken) -> None:
        """The service could not be reached: the quota is not used up."""
        with self._lock:
            self._add(taken.person, taken.quotas, -1)

    def state(self, person: str, profile: str) -> list[dict]:
        """Where a person stands, for the rules of their profile (GET /auth/limits)."""
        with self._lock:
            periods, out = self._periods(), []
            for rule in self.rules:
                if rule.profiles and profile not in rule.profiles:
                    continue
                item = {"name": rule.name, "route": rule.route, "per_minute": rule.per_minute}
                for kind, limit in (("day", rule.per_day), ("month", rule.per_month)):
                    if limit:
                        period, left = periods[kind]
                        item[kind] = {"limit": limit, "used": self._used(rule.name, person, period), "resets_in": left}
                out.append(item)
            return out

    def close(self) -> None:
        if self._db:
            self._db.close()
