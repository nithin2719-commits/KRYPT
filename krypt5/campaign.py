"""Campaign engine — solve a whole CTF board end to end.

login → enumerate every unsolved challenge → (concurrently) download its files,
detect the domain, solve, and SUBMIT the flag. The platform's correct/incorrect
verdict is the ground truth, so KRYPT learns the real flag prefix from the first
correct solve and retries wrong ones with a stronger brain. Fair-play is enforced
by policy.py — hints are never unlocked.
"""
from __future__ import annotations

import os
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Optional

from .agent import solve
from .scoreboard import detect_platform

OnEvent = Optional[Callable[[str, str], None]]


@dataclass
class Outcome:
    name: str
    category: str
    value: int
    status: str          # correct | incorrect | unsolved | already_solved | error…
    flag: Optional[str] = None
    method: str = ""


@dataclass
class CampaignReport:
    outcomes: list[Outcome] = field(default_factory=list)

    @property
    def solved(self):
        return [o for o in self.outcomes if o.status == "correct"]

    @property
    def points(self):
        return sum(o.value for o in self.solved)

    def summary(self) -> str:
        total = len(self.outcomes)
        lines = [f"solved {len(self.solved)}/{total} · {self.points} pts"]
        for o in sorted(self.outcomes, key=lambda x: (x.status != "correct", -x.value)):
            mark = {"correct": "✓", "incorrect": "✗", "unsolved": "·"}.get(o.status, "?")
            lines.append(f"  {mark} [{o.category:10.10}] {o.name:34.34} {o.status}"
                         + (f"  {o.flag}" if o.flag else ""))
        return "\n".join(lines)


def run_campaign(url: str, router, token: str = None, cookie: str = None,
                 max_ch: int = 0, concurrency: int = 2, hub=None,
                 on_event: OnEvent = None) -> CampaignReport:
    def emit(k, d=""):
        if on_event:
            on_event(k, d)

    adapter = detect_platform(url, token, cookie)
    if adapter is None:
        raise RuntimeError(f"no supported CTF platform detected at {url} "
                           "(CTFd expected; check the URL / token)")
    who = adapter.whoami()
    chs = adapter.challenges()
    unsolved = [c for c in chs if not c.solved]
    if max_ch:
        unsolved = unsolved[:max_ch]
    emit("start", f"{adapter.name} as {who} · {len(unsolved)} unsolved / {len(chs)} total")

    report = CampaignReport()
    lock = threading.Lock()
    learned = {"prefix": ""}

    def work(ch):
        try:
            detail = adapter.detail(ch.id)
        except Exception as e:
            with lock:
                report.outcomes.append(Outcome(ch.name, ch.category, ch.value, f"error:{e}"))
            return
        workdir = tempfile.mkdtemp(prefix=f"krypt_c{ch.id}_")
        for furl in detail.files:
            fname = furl.split("?")[0].rstrip("/").split("/")[-1] or "file"
            adapter.download(furl, os.path.join(workdir, fname))
        text = (f"{detail.name}  [{detail.category}] (worth {detail.value})\n"
                f"{detail.description}\n{detail.connection_info}".strip())
        emit("solving", f"[{ch.category}] {ch.name}")

        res = solve(text, workdir, router, expect_prefix=learned["prefix"],
                    hub=hub, max_steps=14)
        status, flag = "unsolved", res.flag
        if res.flag:
            status = adapter.submit(ch.id, res.flag)
            if status == "incorrect":
                # retry harder: force the strong brain, more steps
                res = solve(text, workdir, router, expect_prefix=learned["prefix"],
                            hub=hub, max_steps=22, prefer="agy-hydrogen")
                if res.flag and res.flag != flag:
                    flag = res.flag
                    status = adapter.submit(ch.id, res.flag)
        if status == "correct":
            with lock:
                if not learned["prefix"] and flag and "{" in flag:
                    learned["prefix"] = flag.split("{")[0]
        with lock:
            report.outcomes.append(
                Outcome(ch.name, ch.category, ch.value, status, flag, res.method))
        emit("done", f"{ch.name}: {status}" + (f" {flag}" if status == 'correct' else ""))

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        list(ex.map(work, unsolved))
    emit("finished", report.summary())
    return report
