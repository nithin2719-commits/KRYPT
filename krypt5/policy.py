"""Fair-play policy — KRYPT never spends points on hints.

Hard-enforced: every outbound campaign request passes through assert_fairplay(),
which refuses any hint-read or unlock endpoint. Challenge details are scrubbed of
hint text before they reach a brain, so KRYPT can't even see a hint to use it.
Nithin was emphatic about this across versions — never weaken it.
"""
from __future__ import annotations

NO_HINTS = True

_HINT_MARKERS = ("/api/v1/hints", "/api/v1/unlocks", "/hints/", "/unlock", "unlock_hint")


class HintPolicyViolation(Exception):
    pass


def assert_fairplay(url: str, method: str = "GET") -> None:
    if not NO_HINTS:
        return
    u = (url or "").lower()
    if any(m in u for m in _HINT_MARKERS):
        raise HintPolicyViolation(f"fair-play: refusing hint/unlock request to {url}")


def scrub_detail(detail: dict) -> dict:
    """Strip hint text/fields from a challenge detail so a brain never sees them."""
    if not isinstance(detail, dict):
        return detail
    d = dict(detail)
    for k in ("hints", "hint", "hints_html"):
        d.pop(k, None)
    return d
