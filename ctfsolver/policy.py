"""KRYPT Fair-Play & Authorization Policy — the hardcoded chokepoint.

This module encodes one non-negotiable rule and a small authorization gate:

  *** KRYPT NEVER UNLOCKS, BUYS, OR READS HINTS. ***

Hints in CTF platforms (CTFd `/api/v1/unlocks`, `/api/v1/hints/<id>`, rCTF
unlocks, …) cost points when unlocked. The operator has mandated that KRYPT must
earn every flag on its own merit and never spend points on a hint. That rule is
`NO_HINTS = True` below — a module constant, not a configurable flag. There is no
environment variable, CLI switch, or config key that turns it off. Every outbound
scoreboard request is funneled through :func:`assert_fairplay`, which raises
:class:`HintPolicyViolation` the instant a request would unlock or read a hint, so
a bug elsewhere in the stack can never silently burn points.

Hint *metadata* that a platform volunteers inside a normal challenge-detail
response (counts, costs, locked titles) is scrubbed by :func:`scrub_challenge_detail`
before the briefing ever reaches a solver or the AI brain, so the solver cannot
even be tempted to lean on a hint it was handed for free.
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any

# ---------------------------------------------------------------------------
# THE HARD RULE. Do not make this configurable. It is intentionally a constant.
# ---------------------------------------------------------------------------
NO_HINTS: bool = True

# URL path fragments that, on a state-changing request, spend points to unlock a
# hint — or, on a read, return hint content KRYPT has mandated it will never use.
_HINT_PATH_MARKERS = (
    "/unlocks",          # CTFd: POST {"target": <hint_id>, "type": "hints"}
    "/api/v1/hints",     # CTFd: GET/POST individual hint content
    "/hints/",           # generic hint content/unlock
    "/hint/",            # generic singular
    "/buy_hint",
    "/unlock_hint",
    "/reveal_hint",
    "/takehint",
)

# Request bodies that purchase a hint even when the path looks innocent
# (some platforms POST {"type":"hints"} to a shared /unlocks-style endpoint).
_HINT_BODY_MARKERS = re.compile(r'"?\btype\b"?\s*[:=]\s*"?hints?"?', re.IGNORECASE)


class HintPolicyViolation(RuntimeError):
    """Raised when any code path attempts to unlock, buy, or read a hint.

    This is a hard stop, not a warning. If you see it, a caller tried to spend
    points on a hint — the fix is to remove that call, never to catch and ignore.
    """


def _path_touches_hint(url: str) -> bool:
    try:
        path = (urllib.parse.urlparse(url).path or "").lower()
    except (ValueError, TypeError):
        path = (url or "").lower()
    return any(marker in path for marker in _HINT_PATH_MARKERS)


def assert_fairplay(url: str, method: str = "GET", body: Any = None) -> None:
    """Gatekeeper for every outbound scoreboard request.

    Raises :class:`HintPolicyViolation` if the request would unlock, purchase, or
    read a hint. Everything else (listing challenges, fetching a description,
    downloading an attachment, submitting a flag) passes straight through.

    Called unconditionally by the scoreboard HTTP layer — see
    ``scoreboard._http_request``.
    """
    if not NO_HINTS:  # pragma: no cover - NO_HINTS is hardcoded True
        return

    method_u = (method or "GET").upper()

    # Reading an individual hint's content is forbidden even via GET: the rule is
    # "find the flag WITHOUT hints", so KRYPT must not even look at one.
    if _path_touches_hint(url):
        raise HintPolicyViolation(
            f"KRYPT fair-play policy: blocked {method_u} {url!r} — this endpoint "
            f"unlocks or reads a hint and would spend points. KRYPT never uses hints."
        )

    # Catch point-spending hint purchases that ride on a generic endpoint.
    if method_u in ("POST", "PUT", "PATCH") and body is not None:
        probe = body if isinstance(body, str) else _coerce_body_text(body)
        if probe and _HINT_BODY_MARKERS.search(probe):
            raise HintPolicyViolation(
                f"KRYPT fair-play policy: blocked {method_u} {url!r} — request body "
                f"requests a hint unlock ('type: hints'). KRYPT never uses hints."
            )


def _coerce_body_text(body: Any) -> str:
    try:
        import json
        return json.dumps(body)
    except (TypeError, ValueError):
        try:
            return str(body)
        except Exception:
            return ""


def scrub_challenge_detail(detail: dict) -> dict:
    """Strip hint content from a challenge-detail dict before it reaches a solver.

    Replaces any ``hints`` array with a bare count under ``hints_available`` and
    stamps ``hints_used: False`` so writeups can certify the flag was earned
    without hints. The original hint text is dropped entirely — the solver brain
    never sees it.
    """
    if not isinstance(detail, dict):
        return detail
    out = dict(detail)
    raw = out.pop("hints", None)
    out["hints_available"] = len(raw) if isinstance(raw, (list, tuple)) else 0
    out["hints_used"] = False
    return out


def fairplay_banner() -> str:
    return (
        "FAIR PLAY: KRYPT never unlocks, buys, or reads hints. Every flag is "
        "earned without spending hint points (policy.NO_HINTS = True)."
    )


# ---------------------------------------------------------------------------
# Authorization gate (unchanged intent from the rest of KRYPT): this tool is for
# sanctioned CTF competitions, practice material, and targets you are explicitly
# authorized to test. The campaign/worker drivers surface this on startup.
# ---------------------------------------------------------------------------
AUTHORIZATION_NOTICE = (
    "AUTHORIZED USE ONLY — point KRYPT at CTF challenge infrastructure you are "
    "sanctioned to attack (a competition you have entered, practice material, or "
    "targets you own). You are responsible for staying within that scope."
)
