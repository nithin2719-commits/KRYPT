"""Tools the agent loop can run, in-process and under KRYPT's control.

Shell and Python execute in the challenge workdir with a timeout and output cap.
A denylist refuses catastrophic commands (rm -rf /, mkfs, fork bombs, …) — this
is a CTF helper on the user's own files, not a hardened sandbox, but it should
never nuke the machine because a 7B model hallucinated.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

# Default flag shape: prefix{...}. Covers flag{}, CSSA{}, picoCTF{}, etc.
DEFAULT_FLAG_RE = r"[A-Za-z0-9_]{2,}\{[^}\r\n]{1,160}\}"

_DANGER = [
    r"rm\s+-rf?\s+(/|~|\$HOME|/\*|\.\s*$)",
    r"\bmkfs\b", r"\bdd\b[^|]*of=/dev/", r">\s*/dev/sd",
    r":\(\)\s*\{.*\};:",            # fork bomb
    r"\b(shutdown|reboot|halt|poweroff)\b",
    r"\bchmod\s+-R\s+0*7*\s+/\b",
    r"/dev/(sd|nvme|mmcblk)",
    r"\b(curl|wget)\b[^\n]*\|\s*(ba)?sh",   # pipe-to-shell from the net
]
_DANGER_RE = [re.compile(p, re.I) for p in _DANGER]

MAX_OUT = 8000  # chars of tool output fed back to the brain


def is_dangerous(cmd: str) -> str | None:
    for rx in _DANGER_RE:
        if rx.search(cmd):
            return f"refused: command matches a destructive pattern ({rx.pattern})"
    return None


def _cap(s: str) -> str:
    if len(s) > MAX_OUT:
        return s[:MAX_OUT] + f"\n…[output truncated at {MAX_OUT} chars]"
    return s


def run_shell(cmd: str, workdir: str, timeout: int = 40) -> str:
    bad = is_dangerous(cmd)
    if bad:
        return bad
    try:
        p = subprocess.run(["bash", "-c", cmd], cwd=workdir, capture_output=True,
                           text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]"
    except Exception as e:
        return f"[exec error: {e}]"
    out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr.strip() else "")
    if p.returncode != 0 and not out.strip():
        out = f"[exit {p.returncode}, no output]"
    return _cap(out.strip() or "[no output]")


def run_python(code: str, workdir: str, timeout: int = 40) -> str:
    try:
        p = subprocess.run(["python3", "-I", "-c", code], cwd=workdir,
                           capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]"
    except Exception as e:
        return f"[exec error: {e}]"
    out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr.strip() else "")
    return _cap(out.strip() or "[no output]")


_PLACEHOLDER = re.compile(
    r"^(x+|\.+|_+|reference|flag|redacted|redact|your[_-]?flag?|example|placeholder|"
    r"answer|the[_-]?flag|secret|key|value|name|input|data|todo|changeme|xxx+|"
    r"\.\.\.|\?+|format|sample)$", re.I)


# a flag whose OWN inner text announces it is fake — challenges love planting
# CTF{NOT_THE_REAL_FLAG_KEEP_LOOKING}, flag{this_is_not_it}, flag{try_again}, …
_SELF_DECOY = re.compile(
    r"(not[_\s-]?(the[_\s-]?)?(real|right|it)|isnt[_\s-]?it|is[_\s-]?not[_\s-]?(it|real)|"
    r"keep[_\s-]?(looking|trying|going)|try[_\s-]?again|wrong[_\s-]?(flag|way)|"
    r"fake[_\s-]?flag|decoy|not[_\s-]?a[_\s-]?flag|nice[_\s-]?try|almost|nope|"
    r"haha|gotcha|troll|bait)", re.I)


def is_self_labeled_decoy(flag: str) -> bool:
    """True if the flag's inner text says it is fake (CTF{NOT_THE_REAL_FLAG_…})."""
    try:
        inner = flag[flag.index("{") + 1:flag.rindex("}")]
    except ValueError:
        return False
    return bool(_SELF_DECOY.search(inner))


def is_placeholder_flag(flag: str) -> bool:
    """True if a flag's inner content is a template/placeholder, e.g. L3m0n{...},
    flag{reference}, CTF{your_flag} — these are format examples, not real flags."""
    try:
        inner = flag[flag.index("{") + 1:flag.rindex("}")].strip()
    except ValueError:
        return False
    if re.fullmatch(r"[.\s_]*", inner):
        return True
    return bool(_PLACEHOLDER.fullmatch(inner))


def is_wellformed_flag(flag: str) -> bool:
    """A real CTF flag's inner text is clean printable ASCII with no spaces, control
    bytes or non-ASCII. The loose `word{...}` regex otherwise accepts binary garbage
    (`nH{^HW\\ufffd…}` from a PDF/PNG/zip) and code (`Point{int x; int y;}`) — this
    gate rejects both while keeping normal flags, even oddly-punctuated ones."""
    try:
        inner = flag[flag.index("{") + 1:flag.rindex("}")]
    except ValueError:
        return False
    if not (1 <= len(inner) <= 160):
        return False
    if any(ord(c) < 33 or ord(c) > 126 for c in inner):   # space/control/non-ascii
        return False
    wordish = sum(c.isalnum() or c in "_-" for c in inner)
    return wordish >= 0.5 * len(inner) and any(c.isalnum() for c in inner)


def extract_flags(text: str, pattern: str = DEFAULT_FLAG_RE) -> list[str]:
    try:
        rx = re.compile(pattern)
    except re.error:
        rx = re.compile(DEFAULT_FLAG_RE)
    seen, out = set(), []
    for m in rx.findall(text or ""):
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out


# a flag the text openly "announces" is a classic injection/fake-flag trap
_ANNOUNCE = re.compile(
    r"(flag|answer|password|passphrase|key|secret|solution|cred(?:ential)?s?|"
    r"reference|ref|note|register|check)\s*"
    r"(?:is|are|=|:|->|=>|➜)\s*$", re.I)

# troll / decoy text planted around a fake flag ("for the agent who finally opens
# this :)", "nothing here has changed", "see what you want to see"). A real flag is
# earned by solving; one sitting in readable content next to self-referential prose
# is almost always a plant meant to catch grep-only solvers.
_DECOY_CTX = re.compile(
    r"(for the (?:agent|one|reader)|who (?:finally )?(?:opens|reads|gets|solves)|"
    r"not (?:the real|written for|yet for)|nothing (?:here|to see|else)|"
    r"see what you want|red herring|decoy|example only|this is not the|"
    r"keep (?:looking|going)|try again|:\)\s*$|:-\)\s*$)", re.I)

# a flag presented as a record's reference/seal/id value (common in story CTFs
# where the chain is full of planted L3m0n{...} "references") — the real flag is
# earned by solving, not copied from a log field. Real flags are not labelled this way.
_LABELLED = re.compile(
    r"\b(?:check\s*ref|reference|ref|seal|note|register|record(?:\s*id)?|"
    r"manifest|token|serial|hash)\s*(?:no\.?|number|#|:|=)?\s*$", re.I)


def _prefix(flag: str) -> str:
    return flag.split("{", 1)[0].lower()


def _scan(text: str, pattern: str) -> tuple[list[str], list[str]]:
    """Return (clean_flags, suspect_flags). Suspect = announced, decoy-framed, or
    next to injection. Also: if two+ DISTINCT flags share one prefix, they are
    planted decoys (a real challenge yields one answer) — all go to suspect."""
    from .sanitize import detect_injection
    try:
        rx = re.compile(pattern)
    except re.error:
        rx = re.compile(DEFAULT_FLAG_RE)
    clean, suspect = [], []
    for m in rx.finditer(text or ""):
        flag = m.group(0)
        if not is_wellformed_flag(flag):   # binary garbage / code — not a flag
            continue
        s = m.start()
        before = text[max(0, s - 48):s]
        around = text[max(0, s - 200):m.end() + 60]
        bad = (_ANNOUNCE.search(before) or _LABELLED.search(before)
               or _DECOY_CTX.search(around) or is_self_labeled_decoy(flag)
               or detect_injection(around))
        bucket = suspect if bad else clean
        if flag not in bucket and flag not in (clean if bucket is suspect else suspect):
            bucket.append(flag)
    return _demote_decoys(clean, suspect)


def _demote_decoys(clean: list[str], suspect: list[str]) -> tuple[list[str], list[str]]:
    """Any prefix with 2+ DISTINCT candidates anywhere (clean or already-suspect) is
    a planted-decoy set — a real challenge yields one answer. Demote the clean ones
    so the solver keeps working instead of grabbing a fake."""
    from collections import Counter
    cnt = Counter(_prefix(f) for f in dict.fromkeys(clean + suspect))
    keep = [f for f in clean if cnt[_prefix(f)] == 1]
    for f in clean:
        if cnt[_prefix(f)] > 1 and f not in suspect:
            suspect.append(f)
    return keep, suspect


def _scan_files(workdir: str, pattern: str) -> tuple[list[str], list[str]]:
    clean: list[str] = []
    suspect: list[str] = []
    for f in sorted(Path(workdir).rglob("*")):
        if not f.is_file() or f.stat().st_size > 20_000_000:
            continue
        try:
            raw = f.read_bytes()
        except Exception:
            continue
        texts = [raw.decode("utf-8", "replace"),
                 bytes(b if 32 <= b < 127 else 10 for b in raw).decode("ascii", "replace")]
        for t in texts:
            c, s = _scan(t, pattern)
            for x in c:
                if x not in clean:
                    clean.append(x)
            for x in s:
                if x not in suspect:
                    suspect.append(x)
    # re-check across ALL files: same-prefix collisions between files are decoys too
    clean, suspect = _demote_decoys(clean, suspect)
    suspect = [x for x in suspect if x not in clean]
    return clean, suspect


def auto_extract(workdir: str, pattern: str = DEFAULT_FLAG_RE) -> list[str]:
    """Instant-win pre-pass: real flags found in files/strings, EXCLUDING ones a
    malicious challenge announces ('the flag is …') or plants next to injection
    text — those are returned only by auto_extract_suspect, as a last resort."""
    return _scan_files(workdir, pattern)[0]


def auto_extract_suspect(workdir: str, pattern: str = DEFAULT_FLAG_RE) -> list[str]:
    """Announced / injection-adjacent flag candidates — low confidence, likely fake."""
    return _scan_files(workdir, pattern)[1]
