"""KRYPT Knowledge Retrieval — expert CTF technique sheets for the brain.

Indexes the local CTF skill libraries (the ctf-skills reference at
~/.claude/skills-src/ctf-skills, plus the anthropic-cybersec library if present)
and retrieves the most relevant technique notes for a given category + briefing.
The reasoning brain injects these as context so the local models solve with expert
priors instead of reasoning from a blank slate.

Skill content is treated strictly as reference DATA: it is only ever concatenated
into a reasoning prompt whose output is scanned for flag patterns — it is never
executed, and nothing is run from the skill directories.
"""
from __future__ import annotations

import functools
import os
import re
from typing import Optional

_DEFAULT_ROOTS = [
    os.environ.get("KRYPT_SKILLS_PATH", ""),
    os.path.expanduser("~/.claude/skills-src/ctf-skills"),
    os.path.expanduser("~/.claude/skills-src/claude-ctf-skills/skills"),
    os.path.expanduser("~/.claude/skills-src/claude-bughunter/skills"),
    os.path.expanduser("~/.claude/skills-src/anthropic-cybersec"),
]

# KRYPT category -> candidate skill directory basenames.
_CAT_DIRS = {
    "pwn": ["ctf-pwn"], "rev": ["ctf-reverse"], "reverse": ["ctf-reverse"],
    "web": ["ctf-web", "web2-recon", "web3-audit", "security-arsenal"],
    "crypto": ["ctf-crypto"],
    "forensics": ["ctf-forensics"], "stego": ["ctf-forensics"],
    "osint": ["ctf-osint", "osint-methodology", "offensive-osint"],
    "malware": ["ctf-malware"],
    "misc": ["ctf-misc"], "ai": ["ctf-ai-ml"], "ml": ["ctf-ai-ml"],
    "pcap": ["ctf-forensics"], "network": ["ctf-forensics"],
    "cloud": ["okta-attack", "m365-entra-attack", "security-arsenal"],
}


def _roots() -> list[str]:
    seen, out = set(), []
    for r in _DEFAULT_ROOTS:
        if r and os.path.isdir(r) and r not in seen:
            seen.add(r)
            out.append(r)
    return out


@functools.lru_cache(maxsize=1)
def _index() -> list[tuple[str, str, str]]:
    """Build (category_dir_basename, path, lowercased_head) for every skill .md."""
    out: list[tuple[str, str, str]] = []
    for root in _roots():
        for dirpath, dirnames, files in os.walk(root):
            if ".git" in dirnames:
                dirnames.remove(".git")
            for fn in files:
                if not fn.endswith(".md"):
                    continue
                path = os.path.join(dirpath, fn)
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        head = fh.read(4000)
                except OSError:
                    continue
                out.append((os.path.basename(dirpath), path, head.lower()))
    return out


def available() -> bool:
    return bool(_index())


def _read(path: str, max_chars: int) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(max_chars)
    except OSError:
        return ""


def retrieve(category: str, briefing: str = "", max_chars: int = 2800) -> str:
    """Return the most relevant technique notes for a category + briefing.

    Combines the category overview (SKILL.md) with the single best-matching
    technique file, scored by keyword overlap with the briefing. Empty string if
    no skill library is installed.
    """
    idx = _index()
    if not idx:
        return ""
    cat = (category or "").lower().strip()
    wanted = _CAT_DIRS.get(cat, [f"ctf-{cat}", cat])
    cat_files = [e for e in idx if e[0] in wanted]
    if not cat_files:
        return ""

    parts: list[str] = []
    skill_md = next((e for e in cat_files if e[1].endswith("SKILL.md")), None)
    if skill_md:
        parts.append(_read(skill_md[1], max_chars // 2))

    terms = set(re.findall(r"[a-z0-9]{4,}", (briefing or "").lower()))
    best: Optional[str] = None
    best_score = 0
    for _cat, path, head in cat_files:
        if path.endswith("SKILL.md"):
            continue
        base = os.path.basename(path).lower()
        score = sum(1 for t in terms if t in head) + sum(2 for t in terms if t in base)
        if score > best_score:
            best, best_score = path, score
    if best and best_score > 0:
        parts.append(_read(best, max_chars // 2))
    elif not skill_md:
        parts.append(_read(cat_files[0][1], max_chars))

    return "\n\n".join(p for p in parts if p).strip()[:max_chars]


def categories() -> list[str]:
    """List the skill categories currently available."""
    return sorted({c for c, _p, _h in _index() if c.startswith("ctf-") or "-" in c})
