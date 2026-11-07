"""Platform adapters — fetch challenges, download files, submit flags.

CTFd is implemented (by far the most common platform); a generic probe detects
it. Auth is a CTFd **API token** (Authorization: Token …, no CSRF needed) or a
session cookie (CSRF nonce fetched from the page). Every request goes through the
fair-play gate, so hint/unlock endpoints are refused. The User-Agent is a generic
"KRYPT" — no personal info ever leaves the box.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Optional

import requests

from .policy import assert_fairplay, scrub_detail


@dataclass
class Challenge:
    id: int
    name: str
    category: str
    value: int = 0
    description: str = ""
    files: list[str] = field(default_factory=list)
    connection_info: str = ""
    solved: bool = False


class CTFdAdapter:
    name = "ctfd"

    def __init__(self, base: str, token: str = None, cookie: str = None):
        self.base = base.rstrip("/")
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "KRYPT"
        self.s.headers["Accept"] = "application/json"
        if token:
            self.s.headers["Authorization"] = f"Token {token}"
        if cookie:
            self.s.headers["Cookie"] = cookie
        self._csrf = None
        if cookie and not token:
            self._fetch_csrf()

    def _fetch_csrf(self):
        try:
            assert_fairplay(self.base + "/")
            r = self.s.get(self.base + "/", timeout=20)
            m = re.search(r"['\"]csrfNonce['\"]\s*:\s*['\"]([0-9a-fA-F]+)['\"]", r.text)
            if m:
                self._csrf = m.group(1)
                self.s.headers["CSRF-Token"] = self._csrf
        except Exception:
            pass

    def _get(self, path: str) -> dict:
        url = self.base + path
        assert_fairplay(url)
        r = self.s.get(url, timeout=30)
        r.raise_for_status()
        return r.json()

    def whoami(self) -> str:
        try:
            return (self._get("/api/v1/users/me").get("data") or {}).get("name", "?")
        except Exception:
            return "?"

    def challenges(self) -> list[Challenge]:
        data = self._get("/api/v1/challenges").get("data") or []
        out = []
        for c in data:
            out.append(Challenge(
                id=c.get("id"), name=c.get("name", ""), category=c.get("category", ""),
                value=c.get("value", 0) or 0,
                solved=bool(c.get("solved_by_me")) or c.get("solved_by_me") == "solved"))
        return out

    def detail(self, cid: int) -> Challenge:
        d = scrub_detail(self._get(f"/api/v1/challenges/{cid}").get("data") or {})
        files = d.get("files") or []
        files = [f if f.startswith("http") else self.base + f for f in files]
        return Challenge(
            id=d.get("id", cid), name=d.get("name", ""), category=d.get("category", ""),
            value=d.get("value", 0) or 0, description=d.get("description", "") or "",
            files=files, connection_info=d.get("connection_info", "") or "",
            solved=False)

    def download(self, file_url: str, dest: str) -> bool:
        assert_fairplay(file_url)
        try:
            r = self.s.get(file_url, timeout=120)
            r.raise_for_status()
            with open(dest, "wb") as fh:
                fh.write(r.content)
            return True
        except Exception:
            return False

    def submit(self, cid: int, flag: str) -> str:
        """Return 'correct' | 'incorrect' | 'already_solved' | 'ratelimited' | 'error'."""
        url = self.base + "/api/v1/challenges/attempt"
        assert_fairplay(url, "POST")
        try:
            r = self.s.post(url, json={"challenge_id": cid, "submission": flag}, timeout=30)
            if r.status_code == 429:
                return "ratelimited"
            return ((r.json().get("data") or {}).get("status") or "error").lower()
        except Exception as e:
            return f"error:{str(e)[:40]}"


def detect_platform(base: str, token: str = None, cookie: str = None):
    """Return a working adapter for the URL, or None."""
    base = base.rstrip("/")
    # CTFd exposes /api/v1/challenges
    try:
        a = CTFdAdapter(base, token, cookie)
        assert_fairplay(base + "/api/v1/challenges")
        r = a.s.get(base + "/api/v1/challenges", timeout=20)
        if r.status_code in (200, 403) and "application/json" in r.headers.get("content-type", ""):
            # 403 = auth needed but endpoint exists (CTFd); 200 = open
            return a
    except Exception:
        pass
    return None


def load_creds() -> dict:
    """CTF creds from env or ~/.config/krypt/campaign.env (CTFD_URL/CTFD_TOKEN/CTF_COOKIE)."""
    from .config import getkey
    return {
        "url": getkey("CTFD_URL", "CTF_URL"),
        "token": getkey("CTFD_TOKEN", "CTF_TOKEN"),
        "cookie": getkey("CTF_COOKIE", "CTFD_COOKIE"),
    }
