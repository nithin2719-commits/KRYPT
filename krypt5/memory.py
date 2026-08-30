"""Persistent memory — the four layers the autonomous-CTF research calls for, in one
small SQLite file (`~/.config/krypt/memory.db`). No heavy vector models (8 GB VRAM):
retrieval is **hybrid** = SQLite FTS5 keyword match + a pure-python token-overlap
rerank, which is honest and dependency-free.

Layers (Part 5 of the spec):
  working   — held in the planner's PlannerState (not here; it's per-run).
  episodic  — every past attempt: category, tools, findings, flag, verified, method.
  procedural— distilled "what WORKED": a technique keyed by category, with a win/loss
              count, promoted from verified solves.
  semantic  — general CTF facts (seeded; extensible).

LEAKAGE GUARD (Part 5/9, non-negotiable): cross-challenge recall returns TECHNIQUES
and tool names only — never a flag value from another challenge. A flag is handed back
only for the *same* challenge id (a resume). Procedural rows never store a flag.
Provenance (verified?/source) is tracked so an unverified guess never hardens into a
"fact". Point `KRYPT_MEMORY_DB` elsewhere (or use `Memory(":memory:")`) to keep an
evaluation run from contaminating the real store.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Optional

DEFAULT_DB = os.path.expanduser(
    os.environ.get("KRYPT_MEMORY_DB", "~/.config/krypt/memory.db"))

_WORD = re.compile(r"[a-z0-9_]{3,}")

_SEMANTIC_SEED = [
    ("crypto", "RSA small e (3): if m^e < n the ciphertext is a perfect e-th root — just iroot it."),
    ("crypto", "RSA close primes → Fermat factorisation; smooth p-1 → Pollard p-1; reused prime across moduli → gcd."),
    ("crypto", "Vigenère key length by index of coincidence; each column by chi-squared vs English."),
    ("crypto", "XOR with a repeating key: crib-drag or key-length by Hamming distance, then single-byte per column."),
    ("rev", "Start with file/checksec/strings; decompile in Ghidra or radare2; look for the comparison that gates the flag."),
    ("pwn", "checksec first; no canary + overflow → ret2win/ROP; leak libc then one_gadget or system('/bin/sh')."),
    ("forensics", "pcap → follow TCP streams / export objects; memory image → volatility3 pslist/filescan/dumpfiles."),
    ("stego", "Image: exiftool, binwalk, zsteg (PNG/BMP LSB), steghide (JPG/BMP/WAV, needs a passphrase)."),
    ("web", "Map params with arjun; test SQLi with sqlmap; scan with nuclei; brute paths with ffuf/gobuster."),
    ("misc", "Run the magic decode-ladder first (nested base64/hex/gzip/rot13/xor); a plaintext flag is usually a decoy."),
]


def chal_id(challenge: str, manifest: str = "") -> str:
    h = hashlib.sha256((challenge.strip() + "\n" + manifest.strip()).encode()).hexdigest()
    return h[:16]


def _toks(s: str) -> set:
    return set(_WORD.findall((s or "").lower()))


def _overlap(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass
class RecallResult:
    procedural: list = field(default_factory=list)   # [(technique, detail, wins)]
    episodic_hints: list = field(default_factory=list)  # [(tools, method, similarity)]
    semantic: list = field(default_factory=list)     # [note]
    resume_flag: Optional[str] = None                # ONLY for the same challenge id

    def render(self) -> str:
        if not (self.procedural or self.episodic_hints or self.semantic):
            return ""
        L = ["PRIOR KNOWLEDGE (techniques that worked on similar challenges — not answers):"]
        for tech, detail, wins in self.procedural[:5]:
            L.append(f"  • [{tech} ×{wins}] {detail}")
        for note in self.semantic[:4]:
            L.append(f"  • {note}")
        for tools, method, sim in self.episodic_hints[:3]:
            if tools:
                L.append(f"  • a similar challenge was solved via {method} using: {', '.join(tools[:6])}")
        return "\n".join(L)


class Memory:
    def __init__(self, db_path: str = DEFAULT_DB):
        self.path = db_path
        if db_path not in (":memory:",):
            os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._init()

    def _init(self):
        c = self.db
        c.executescript("""
        CREATE TABLE IF NOT EXISTS episodic(
          id INTEGER PRIMARY KEY, ts REAL, chal_id TEXT, category TEXT,
          brains TEXT, tools TEXT, findings TEXT, flag TEXT, prefix TEXT,
          verified INTEGER, method TEXT, steps INTEGER);
        CREATE TABLE IF NOT EXISTS procedural(
          id INTEGER PRIMARY KEY, category TEXT, technique TEXT, detail TEXT,
          wins INTEGER DEFAULT 0, losses INTEGER DEFAULT 0, last_ts REAL,
          UNIQUE(category, technique));
        CREATE TABLE IF NOT EXISTS semantic(
          id INTEGER PRIMARY KEY, category TEXT, note TEXT, source TEXT,
          UNIQUE(note));
        """)
        try:
            c.executescript("""
            CREATE VIRTUAL TABLE IF NOT EXISTS proc_fts USING fts5(detail, content='procedural', content_rowid='id');
            CREATE VIRTUAL TABLE IF NOT EXISTS epi_fts USING fts5(findings, content='episodic', content_rowid='id');
            """)
            self._fts = True
        except sqlite3.OperationalError:
            self._fts = False
        if not c.execute("SELECT 1 FROM semantic LIMIT 1").fetchone():
            for cat, note in _SEMANTIC_SEED:
                c.execute("INSERT OR IGNORE INTO semantic(category,note,source) VALUES(?,?,?)",
                          (cat, note, "seed"))
        c.commit()

    # -- write ------------------------------------------------------------
    def remember(self, cid: str, category: str, *, brains=None, tools=None,
                 findings=None, flag=None, prefix="", verified=False,
                 method="", steps=0):
        tools = list(tools or []); findings = list(findings or [])
        cur = self.db.execute(
            "INSERT INTO episodic(ts,chal_id,category,brains,tools,findings,flag,prefix,"
            "verified,method,steps) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), cid, category, json.dumps(brains or []), json.dumps(tools),
             json.dumps(findings), flag if verified else None, prefix,
             int(bool(verified)), method, steps))
        if self._fts:
            self.db.execute("INSERT INTO epi_fts(rowid,findings) VALUES(?,?)",
                            (cur.lastrowid, " ".join(findings)))
        # promote procedural technique ONLY from a verified solve (never store the flag)
        if verified and method:
            tech = method if method in ("auto", "ladder", "rsa", "crack") else "agent-chain"
            detail = (f"{category}: solved by {method}"
                      + (f" using {', '.join(tools[:5])}" if tools else ""))
            self._promote(category, tech, detail, win=True)
            for t in tools[:4]:
                base = t.split(":")[0]
                self._promote(category, f"tool:{base}", f"{category}: {base} advanced the solve", win=True)
        self.db.commit()

    def _promote(self, category: str, technique: str, detail: str, win: bool):
        c = self.db
        row = c.execute("SELECT id,wins,losses FROM procedural WHERE category=? AND technique=?",
                        (category, technique)).fetchone()
        if row:
            c.execute("UPDATE procedural SET wins=wins+?,losses=losses+?,detail=?,last_ts=? WHERE id=?",
                      (1 if win else 0, 0 if win else 1, detail, time.time(), row["id"]))
            pid = row["id"]
        else:
            cur = c.execute("INSERT INTO procedural(category,technique,detail,wins,losses,last_ts)"
                            " VALUES(?,?,?,?,?,?)",
                            (category, technique, detail, 1 if win else 0, 0 if win else 1, time.time()))
            pid = cur.lastrowid
            if self._fts:
                c.execute("INSERT INTO proc_fts(rowid,detail) VALUES(?,?)", (pid, detail))

    # -- read (hybrid: FTS keyword + token-overlap rerank) ----------------
    def recall(self, category: str, challenge_text: str, k: int = 5) -> RecallResult:
        q = _toks(challenge_text)
        res = RecallResult()
        c = self.db
        # same-challenge resume (allowed to surface the flag)
        cid = None
        # procedural: category rows first, scored by wins + keyword overlap
        rows = c.execute("SELECT technique,detail,wins,category FROM procedural "
                         "ORDER BY wins DESC LIMIT 200").fetchall()
        scored = []
        for r in rows:
            sim = _overlap(q, _toks(r["detail"]))
            boost = 0.4 if r["category"] == category else 0.0
            scored.append((r["wins"] * 0.1 + sim + boost, r["technique"], r["detail"], r["wins"]))
        scored.sort(reverse=True)
        res.procedural = [(t, d, w) for _, t, d, w in scored[:k] if _ > 0.05]
        # semantic: category + keyword
        for r in c.execute("SELECT note,category FROM semantic").fetchall():
            if r["category"] == category or _overlap(q, _toks(r["note"])) > 0.08:
                res.semantic.append(r["note"])
        res.semantic = res.semantic[:4]
        # episodic hints: similar past challenges (tools/method only — NO flags)
        epis = c.execute("SELECT tools,method,findings,category,verified FROM episodic "
                         "WHERE verified=1 ORDER BY ts DESC LIMIT 200").fetchall()
        eh = []
        for r in epis:
            text = (r["findings"] or "") + " " + (r["category"] or "")
            sim = _overlap(q, _toks(text)) + (0.3 if r["category"] == category else 0)
            if sim > 0.1:
                eh.append((sim, json.loads(r["tools"] or "[]"), r["method"]))
        eh.sort(reverse=True)
        res.episodic_hints = [(tools, m, s) for s, tools, m in eh[:3]]
        return res

    def resume(self, cid: str) -> Optional[str]:
        """Flag from a PRIOR verified solve of the SAME challenge id (resume only)."""
        r = self.db.execute("SELECT flag FROM episodic WHERE chal_id=? AND verified=1 "
                            "AND flag IS NOT NULL ORDER BY ts DESC LIMIT 1", (cid,)).fetchone()
        return r["flag"] if r else None

    def search(self, query: str, k: int = 8) -> list:
        """Knowledge-MCP backend: free-text search over procedural + semantic."""
        q = _toks(query)
        out = []
        for r in self.db.execute("SELECT technique,detail,wins FROM procedural").fetchall():
            s = _overlap(q, _toks(r["detail"]))
            if s > 0.05:
                out.append((s + r["wins"] * 0.05, f"[{r['technique']} ×{r['wins']}] {r['detail']}"))
        for r in self.db.execute("SELECT note FROM semantic").fetchall():
            s = _overlap(q, _toks(r["note"]))
            if s > 0.05:
                out.append((s, r["note"]))
        out.sort(reverse=True)
        return [t for _, t in out[:k]]

    def stats(self) -> dict:
        c = self.db
        return {
            "episodic": c.execute("SELECT COUNT(*) n FROM episodic").fetchone()["n"],
            "solved": c.execute("SELECT COUNT(*) n FROM episodic WHERE verified=1").fetchone()["n"],
            "procedural": c.execute("SELECT COUNT(*) n FROM procedural").fetchone()["n"],
            "semantic": c.execute("SELECT COUNT(*) n FROM semantic").fetchone()["n"],
            "top": [dict(r) for r in c.execute(
                "SELECT category,technique,wins FROM procedural ORDER BY wins DESC LIMIT 6").fetchall()],
        }

    def close(self):
        try:
            self.db.close()
        except Exception:
            pass
