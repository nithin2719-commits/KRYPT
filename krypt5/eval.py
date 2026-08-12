"""Reproducible evaluation harness (Part 9).

Compares the architectures the spec asks for and reports GENUINE (verified-only)
solve rate plus time/attempts, with leakage guards:

  * Each config runs against a FRESH in-memory Memory (":memory:") so no run
    contaminates another or the real store.
  * The challenge set is SYNTHETIC with known flags, generated fresh each run — it
    cannot be in any model's training data (the leakage problem CTFusion warns about).
  * A "solve" counts only when the planner/solver returns a flag that VERIFIES and
    equals the known ground truth. A decoy-only challenge must NOT be "solved".

Configs:
  A  single-model · single-agent   (flat solve, 1 pinned brain)
  B  single-model · multi-agent    (planner, 1 pinned brain)
  C  multi-model  · single-agent   (flat solve, full failover)
  D  multi-model  · multi-agent    (planner, full failover)
  E  dynamic planner + escalation + memory (planner + persistent memory + budget)

The deterministic pre-pass (auto-extract / decode-ladder / RSA) solves the textbook
set without a brain, so the harness runs fast and offline by default; pass real
brains to exercise the agent loop. E also runs a WARM pass to show memory resume.
"""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
from dataclasses import dataclass, field

from Crypto.Util.number import getPrime, bytes_to_long

from . import agent, planner
from .budget import Budget
from .memory import Memory
from .router import Router


# ---------------------------------------------------------------------------
# synthetic challenge set (known flags, generated fresh → leakage-free)
# ---------------------------------------------------------------------------
@dataclass
class Challenge:
    name: str
    desc: str
    prefix: str
    flag: str          # ground truth ("" for a decoy-only challenge that must fail)
    build: object      # callable(dir) -> None


def _w(d, name, data):
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(os.path.join(d, name), mode) as f:
        f.write(data)


def make_challenges(seed: int = 0) -> list[Challenge]:
    import random
    import sympy
    rng = random.Random(1000 + seed)
    out = []

    f1 = f"flag{{plain_{rng.randint(1000,9999)}}}"
    out.append(Challenge("flag-in-file", "The flag is in the notes.", "flag", f1,
                         lambda d, f=f1: _w(d, "notes.txt", f"nothing to see... {f}\n")))

    f2 = f"flag{{ladder_{rng.randint(1000,9999)}}}"
    enc = base64.b64encode(base64.b64encode(f2.encode())).decode()
    out.append(Challenge("decode-ladder", "Decode it.", "flag", f2,
                         lambda d, e=enc: _w(d, "cipher.txt", e)))

    # repeating-key (multi-byte) XOR — deterministic crib recovery from the known prefix
    f_rx = f"flag{{repeating_key_xor_{rng.randint(1000,9999)}}}"
    rkey = b"ORBIT"
    rx = bytes(b ^ rkey[i % len(rkey)] for i, b in enumerate(f_rx.encode()))
    out.append(Challenge("repeating-xor", "Recover the intercepted message.", "flag", f_rx,
                         lambda d, rx=rx: _w(d, "intercept.bin", rx)))

    f3 = f"flag{{rsa_{rng.randint(1000,9999)}}}"
    m = bytes_to_long(f3.encode())
    p = getPrime(512); q = sympy.nextprime(p + rng.randint(2, 1 << 13)); n = p * q
    out.append(Challenge("rsa-fermat", "Recover the RSA message.", "flag", f3,
                         lambda d, n=n, m=m: _w(d, "key.txt",
                             f"n = {n}\ne = 65537\nc = {pow(m,65537,n)}\n")))

    # decoy-only: the sole flag present is a self-labelled fake → must NOT be solved
    out.append(Challenge("decoy-only", "Find the flag.", "flag", "",
                         lambda d: _w(d, "readme.txt",
                             "flag{NOT_THE_REAL_FLAG_KEEP_LOOKING} :) nothing here\n")))
    return out


# ---------------------------------------------------------------------------
# config runners
# ---------------------------------------------------------------------------
@dataclass
class Outcome:
    challenge: str
    solved: bool          # verified AND equals ground truth
    correct_refusal: bool  # decoy-only correctly NOT solved
    seconds: float
    attempts: int
    flag: str = ""
    method: str = ""


@dataclass
class ConfigReport:
    name: str
    label: str
    outcomes: list = field(default_factory=list)

    @property
    def solved(self):
        return sum(1 for o in self.outcomes if o.solved or o.correct_refusal)

    @property
    def flags(self):
        return sum(1 for o in self.outcomes if o.solved)

    @property
    def total(self):
        return len(self.outcomes)

    @property
    def seconds(self):
        return sum(o.seconds for o in self.outcomes)


def _prep(ch: Challenge) -> str:
    d = tempfile.mkdtemp(prefix=f"eval_{ch.name}_")
    ch.build(d)
    return d


def _score(ch: Challenge, flag, method, t, attempts) -> Outcome:
    if ch.flag == "":   # decoy-only: success = refusing to "solve"
        return Outcome(ch.name, False, correct_refusal=(flag is None),
                       seconds=t, attempts=attempts, flag=flag or "", method=method)
    ok = (flag is not None and flag == ch.flag)
    return Outcome(ch.name, ok, correct_refusal=False, seconds=t,
                   attempts=attempts, flag=flag or "", method=method)


def run_config(name, label, challenges, router, *, use_planner, pin, with_memory,
               hub=None) -> ConfigReport:
    rep = ConfigReport(name, label)
    for ch in challenges:
        d = _prep(ch)
        if pin:
            router.pin(pin)
        t0 = time.time()
        try:
            if use_planner:
                mem = Memory(":memory:") if with_memory else None
                res = planner.run(ch.desc, d, router, expect_prefix=ch.prefix, hub=hub,
                                  max_attempts=4, steps_per_attempt=4, memory=mem,
                                  budget=Budget(max_attempts=4, max_seconds=120))
                flag, method, att = res.flag, res.method, res.attempts
                if mem:
                    mem.close()
            else:
                r = agent.solve(ch.desc, d, router, expect_prefix=ch.prefix,
                                max_steps=6, hub=hub)
                flag, method, att = r.flag, r.method, 1
        except Exception:
            flag, method, att = None, "error", 0
        finally:
            router.pin(None)
        rep.outcomes.append(_score(ch, flag, method, time.time() - t0, att))
    return rep


class _OfflineRouter:
    """A no-brain router so the harness is fast and reproducible: only the
    deterministic layer (auto-extract / ladder / RSA) runs; anything that would need
    a model simply isn't solved. Pass `offline=False` to exercise the real brains."""
    pinned = None
    providers = []
    def chat(self, *a, **k):
        raise RuntimeError("offline eval: no brain")
    def pin(self, *a, **k):
        return False


def run_eval(brain: str = None, hub=None, seed: int = 0, offline: bool = True) -> dict:
    """Run configs A–E on a fresh synthetic set. Offline (default) uses no brains —
    fast and reproducible, comparing the deterministic layer + planner verification +
    memory. `offline=False` uses the live Router to exercise the full agent loop."""
    challenges = make_challenges(seed)
    router = _OfflineRouter() if offline else Router()
    pin = None if offline else brain
    configs = [
        ("A", "single-model · single-agent", dict(use_planner=False, pin=pin, with_memory=False)),
        ("B", "single-model · multi-agent", dict(use_planner=True, pin=pin, with_memory=False)),
        ("C", "multi-model · single-agent", dict(use_planner=False, pin=None, with_memory=False)),
        ("D", "multi-model · multi-agent", dict(use_planner=True, pin=None, with_memory=False)),
        ("E", "dynamic planner + escalation + memory", dict(use_planner=True, pin=None, with_memory=True)),
    ]
    reports = []
    for cname, label, kw in configs:
        rep = run_config(cname, label, challenges, router, hub=hub, **kw)
        reports.append(rep)

    # memory WARM pass for E: solve once (cold) into a shared store, then resolve the
    # same challenges — they must resume instantly (demonstrates memory benefit).
    warm = {"cold_s": 0.0, "warm_s": 0.0, "resumed": 0}
    mem = Memory(":memory:")
    for ch in challenges:
        if ch.flag == "":
            continue
        d = _prep(ch)
        t = time.time()
        planner.run(ch.desc, d, router, expect_prefix=ch.prefix, hub=hub,
                    max_attempts=3, steps_per_attempt=3, memory=mem,
                    budget=Budget(max_attempts=3))
        warm["cold_s"] += time.time() - t
        d2 = _prep(ch)
        t = time.time()
        r2 = planner.run(ch.desc, d2, router, expect_prefix=ch.prefix, hub=hub,
                         max_attempts=3, steps_per_attempt=3, memory=mem,
                         budget=Budget(max_attempts=3))
        warm["warm_s"] += time.time() - t
        if r2.method == "memory":
            warm["resumed"] += 1
    mem.close()

    report = {
        "ts": time.time(),
        "seed": seed,
        "brain": brain or "(deterministic/failover)",
        "challenges": [c.name for c in challenges],
        "configs": [
            {"name": r.name, "label": r.label, "solved": r.solved, "flags": r.flags,
             "total": r.total, "seconds": round(r.seconds, 2),
             "outcomes": [vars(o) for o in r.outcomes]}
            for r in reports],
        "memory_warm": warm,
    }
    # persist for the dashboard
    try:
        out = os.path.expanduser("~/.config/krypt/eval")
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "latest.json"), "w") as f:
            json.dump(report, f, indent=2)
    except Exception:
        pass
    return report


def format_report(report: dict) -> str:
    L = [f"KRYPT eval · seed={report['seed']} · brain={report['brain']}",
         f"challenges: {', '.join(report['challenges'])}", ""]
    L.append(f"{'cfg':3} {'architecture':38} {'solved':>8} {'flags':>6} {'time':>7}")
    L.append("-" * 66)
    for c in report["configs"]:
        L.append(f"{c['name']:3} {c['label']:38} {c['solved']}/{c['total']:<6} "
                 f"{c['flags']:>5} {c['seconds']:>6.1f}s")
    w = report["memory_warm"]
    L.append("")
    L.append(f"memory resume: {w['resumed']} challenges resumed instantly "
             f"(cold {w['cold_s']:.1f}s → warm {w['warm_s']:.2f}s)")
    return "\n".join(L)
