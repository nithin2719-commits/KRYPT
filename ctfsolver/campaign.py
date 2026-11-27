"""KRYPT Campaign Engine — point it at a CTF, it clears the board.

Give it a scoreboard URL and credentials (an API token, or a username/password it
logs in with). The campaign engine then, fully autonomously:

  1. Authenticates and enumerates every challenge on the board.
  2. Orders the unsolved ones by strategy (easy-first by default).
  3. For each, downloads the attachments, builds a briefing from the public
     description + connection info — **with hints scrubbed out** — and runs the
     GodSolver on it.
  4. Verifies the recovered flag, submits it, and files a writeup.
  5. Resumes where it left off and backs off on rate limits.

It never unlocks, buys, or reads a hint: every scoreboard request goes through the
hard fair-play gate in ctfsolver/policy.py, and briefings are scrubbed before any
solver sees them. Flags are earned, not bought.

Authorized use only — run this against a competition you have entered or practice
material you are allowed to attack.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import threading
import time
import urllib.parse
from typing import Any, Callable, Optional

from . import policy
from .scoreboard import Scoreboard
from .god import GodSolver
from .vault import add_solve, ensure_event

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.join(ROOT, "workspace")

_CONN_HOSTPORT = re.compile(r"(?:nc|ncat|connect(?:\s+to)?)?\s*([a-zA-Z0-9.\-]+)[\s:]+(\d{2,5})\b")
_CONN_URL = re.compile(r"https?://[^\s'\"<>]+")


def _slug(s: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in (s or "x"))[:48] or "x"


def _pick_target(detail: dict, local_files: list[str]) -> str:
    """Choose what to hand the solver: a downloaded file, or a remote service."""
    if local_files:
        # Prefer a binary/archive/image over a stray text file when several exist.
        def rank(p: str) -> int:
            ext = os.path.splitext(p)[1].lower()
            return {".zip": 0, ".tar": 0, ".gz": 0, ".7z": 0, ".elf": 1, ".bin": 1,
                    ".png": 2, ".jpg": 2, ".pcap": 1, ".pcapng": 1}.get(ext, 3)
        return sorted(local_files, key=rank)[0]
    blob = f"{detail.get('connection_info','')} {detail.get('description','')}"
    m = _CONN_URL.search(blob)
    if m:
        return m.group(0)
    m = _CONN_HOSTPORT.search(detail.get("connection_info", "") or "")
    if m:
        return f"{m.group(1)}:{m.group(2)}"
    return ""


class Campaign:
    """Autonomous full-CTF solver over a scoreboard."""

    def __init__(self, url: str, *, platform: str = "ctfd", token: str = "",
                 username: str = "", password: str = "", concurrency: int = 3,
                 strategy: str = "easy-first", flag_format: str = "", event: str = "",
                 auto_submit: bool = True, timeout_per: int = 300,
                 categories: Optional[list[str]] = None,
                 on_progress: Optional[Callable[[str, Any], None]] = None):
        self.url = url.strip().rstrip("/")
        self.platform = platform
        self.token = token
        self.username = username
        self.password = password
        self.concurrency = max(1, int(concurrency))
        self.strategy = strategy
        self.flag_format = flag_format
        self.event = event or f"campaign-{urllib.parse.urlparse(self.url).netloc or 'ctf'}"
        self.auto_submit = auto_submit
        self.timeout_per = timeout_per
        self.categories = [c.lower() for c in (categories or [])]
        self.on_progress = on_progress

        self.sb = Scoreboard(url=self.url, token=token, platform=platform)
        self._submit_lock = threading.Lock()
        self._last_submit = 0.0
        self._min_submit_interval = 1.0  # polite default; raised on rate limits
        self.base_dir = os.path.join(WORKSPACE, f"campaign-{_slug(urllib.parse.urlparse(self.url).netloc)}")
        self.state_path = os.path.join(self.base_dir, "state.json")
        self.state = self._load_state()

    # -- progress / state -------------------------------------------------
    def _emit(self, kind: str, payload: Any) -> None:
        if self.on_progress:
            try:
                self.on_progress(kind, payload)
            except Exception:
                pass

    def _load_state(self) -> dict:
        try:
            with open(self.state_path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {"solved": {}, "attempted": {}}

    def _save_state(self) -> None:
        os.makedirs(self.base_dir, exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, indent=2)
        os.replace(tmp, self.state_path)

    # -- auth -------------------------------------------------------------
    def preflight(self) -> dict:
        print(policy.AUTHORIZATION_NOTICE)
        print(policy.fairplay_banner())
        if not self.token and (self.username or self.password):
            res = self.sb.login(self.username, self.password)
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error", "login failed")}
            self.token = self.sb.token
        conn = self.sb.test_connection()
        if not conn.get("ok"):
            return {"ok": False, "error": conn.get("error", "connection failed")}
        return {"ok": True, "user": conn.get("user", "?"), "score": conn.get("score", 0)}

    # -- ordering ---------------------------------------------------------
    def _order(self, challs: list[dict]) -> list[dict]:
        pending = [c for c in challs if not c.get("solved")
                   and str(c.get("id")) not in self.state["solved"]
                   and (not self.categories or c.get("category") in self.categories)]
        if self.strategy == "easy-first":
            return sorted(pending, key=lambda c: (c.get("value", 0), -c.get("solves", 0)))
        if self.strategy == "high-points":
            return sorted(pending, key=lambda c: -c.get("value", 0))
        return pending

    # -- submission (serialized + rate-limit aware) -----------------------
    def _submit(self, flag: str, cid: str) -> dict:
        for attempt in range(4):
            with self._submit_lock:
                gap = self._min_submit_interval - (time.time() - self._last_submit)
                if gap > 0:
                    time.sleep(gap)
                verdict = self.sb.submit_flag(flag, cid)
                self._last_submit = time.time()
            if verdict.get("status") != "ratelimited":
                return verdict
            self._min_submit_interval = min(self._min_submit_interval * 2, 15.0)
            time.sleep(self._min_submit_interval)
        return verdict

    # -- the per-challenge pipeline --------------------------------------
    def _solve_one(self, chall: dict) -> dict:
        cid = str(chall.get("id"))
        name = chall.get("name", "?")
        category = chall.get("category", "misc")
        value = int(chall.get("value", 0))
        self._emit("challenge_start", {"id": cid, "name": name, "category": category, "value": value})

        detail = self.sb.fetch_challenge_detail(cid) or {}
        # Fair-play assertion: a detail that reached a solver must never carry hints.
        assert "hints" not in detail, "policy breach: raw hints reached the solver"
        briefing = "\n".join(filter(None, [
            f"Challenge: {name}  [{category}, {value} pts]",
            detail.get("description", "") or chall.get("description", ""),
            (f"Connection: {detail.get('connection_info')}" if detail.get("connection_info") else ""),
        ]))

        workdir = os.path.join(self.base_dir, f"{category}-{cid}-{_slug(name)}")
        os.makedirs(workdir, exist_ok=True)
        local_files: list[str] = []
        for furl in detail.get("files", []) or []:
            path = self.sb.download_file(furl, workdir)
            if path:
                local_files.append(path)

        target = _pick_target(detail, local_files)

        result = {"id": cid, "name": name, "category": category, "value": value,
                  "status": "unsolved", "flag": "", "hints_used": False, "files": len(local_files)}
        try:
            god = GodSolver(event=self.event, flag_format=self.flag_format, auto_submit=False)
            solve = god.solve(target=target, briefing=briefing, category=category,
                              flag_format=self.flag_format, workdir=workdir, timeout=self.timeout_per)
        except Exception as e:  # noqa: BLE001
            result["status"] = "error"
            result["error"] = str(e)
            self.state["attempted"][cid] = result
            self._save_state()
            self._emit("challenge_done", result)
            return result

        flag = solve.get("flag", "") if solve.get("solved") else ""
        result["engine_trail"] = [s.get("step") for s in solve.get("steps", [])][-6:]

        if flag:
            result["flag"] = flag
            # Writeup first, so a solved challenge is always documented even if the
            # scoreboard submit later rate-limits or the board is read-only.
            try:
                solve.setdefault("target", {})["hints_used"] = False
                add_solve(self.event, solve, flag, engine="god-campaign")
            except Exception:
                pass
            if self.auto_submit and self.sb.is_configured:
                verdict = self._submit(flag, cid)
                st = verdict.get("status")
                result["status"] = "solved" if st in ("correct", "already_solved") else f"submit_{st}"
                result["verdict"] = verdict.get("message", st)
                if st in ("correct", "already_solved"):
                    self.state["solved"][cid] = {"name": name, "flag": flag, "value": value, "ts": time.time()}
            else:
                result["status"] = "flag_found"
        else:
            result["status"] = "unsolved"

        self.state["attempted"][cid] = {k: result[k] for k in ("status", "name", "category", "value")}
        self._save_state()
        self._emit("challenge_done", result)
        return result

    # -- the campaign -----------------------------------------------------
    def run(self, limit: int = 0) -> dict:
        pre = self.preflight()
        if not pre.get("ok"):
            return {"ok": False, "error": pre.get("error"), "results": []}
        self._emit("start", {"user": pre.get("user"), "url": self.url})

        challs = self.sb.fetch_challenges()
        queue = self._order(challs)
        if limit > 0:
            queue = queue[:limit]
        total_pending = len(queue)
        self._emit("enumerated", {"total": len(challs), "pending": total_pending,
                                  "already_solved": sum(1 for c in challs if c.get("solved"))})

        results: list[dict] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            futures = {ex.submit(self._solve_one, c): c for c in queue}
            for fut in concurrent.futures.as_completed(futures):
                try:
                    results.append(fut.result())
                except Exception as e:  # noqa: BLE001
                    results.append({"id": str(futures[fut].get("id")), "status": "error", "error": str(e)})

        solved = [r for r in results if r.get("status") in ("solved",)]
        found = [r for r in results if r.get("status") in ("solved", "flag_found")]
        points = sum(r.get("value", 0) for r in solved)
        summary = {
            "ok": True,
            "url": self.url,
            "event": self.event,
            "total_challenges": len(challs),
            "attempted": total_pending,
            "solved": len(solved),
            "flags_found": len(found),
            "points_scored": points,
            "hints_used": 0,  # always — fair play is enforced, not counted
            "results": sorted(results, key=lambda r: (r.get("status") != "solved", -r.get("value", 0))),
        }
        self._emit("done", summary)
        return summary


def run_campaign(url: str, **kwargs: Any) -> dict:
    """Convenience entry: build a Campaign and run it to completion."""
    limit = kwargs.pop("limit", 0)
    return Campaign(url, **kwargs).run(limit=limit)
