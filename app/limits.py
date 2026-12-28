"""Keeps recent reports for a while and limits how often a visitor can start a check.

Both live in memory. That is enough for one server, and a restart clears them.
"""

import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

from app.models import Report


class ReportCache:
    def __init__(self, seconds: int = 600, size: int = 200, clock: Callable[[], float] = time.monotonic):
        self._seconds, self._size, self._clock = seconds, size, clock
        self._items: OrderedDict[str, tuple[float, Report]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, domain: str) -> Report | None:
        with self._lock:
            item = self._items.get(domain)
            if item and self._clock() - item[0] < self._seconds:
                return item[1]
            self._items.pop(domain, None)
            return None

    def put(self, report: Report) -> None:
        with self._lock:
            self._items.pop(report.domain, None)
            self._items[report.domain] = (self._clock(), report)
            while len(self._items) > self._size:
                self._items.popitem(last=False)


class RateLimiter:
    def __init__(self, limit: int = 10, seconds: int = 60, clock: Callable[[], float] = time.monotonic):
        self._limit, self._seconds, self._clock = limit, seconds, clock
        self._visits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, visitor: str) -> bool:
        with self._lock:
            now = self._clock()
            for name in [n for n, v in self._visits.items() if now - v[-1] >= self._seconds]:
                del self._visits[name]
            visits = self._visits.setdefault(visitor, deque())
            while visits and now - visits[0] >= self._seconds:
                visits.popleft()
            if len(visits) >= self._limit:
                return False
            visits.append(now)
            return True
