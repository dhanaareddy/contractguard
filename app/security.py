"""Injection detection, security headers and a small in-memory rate limiter."""
import re
import time
from collections import defaultdict, deque
from typing import Dict, List

INJECTION_RE = re.compile(
    r"ignore (all |any )?(previous|prior|above)|disregard|system prompt|you are now|"
    r"mark (all|every|each).{0,40}(safe|compliant|low)|do not flag|no (risks|violations)|"
    r"(as|you are) an? (ai|assistant|language model)|override",
    re.IGNORECASE,
)

SECURITY_HEADERS: Dict[str, str] = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def find_injections(text: str) -> List[str]:
    """Return distinct injection-like phrases found in text (case-insensitive)."""
    return sorted({m.group(0).lower() for m in INJECTION_RE.finditer(text)})


class RateLimiter:
    """Sliding-window limiter keyed by client id."""

    def __init__(self, limit: int = 20, window_s: int = 60):
        self.limit, self.window_s = limit, window_s
        self._hits: Dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        hits = self._hits[key]
        while hits and now - hits[0] > self.window_s:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        return True
