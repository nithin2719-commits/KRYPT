"""Flag detection: sweep text/bytes for CTF flags — precisely.

Priority:
  1. custom  (CTF_FLAG_FORMAT env, the event's exact format)   -> conf 100
  2. named   (flag{}, FLAG{}, CTF{}, <word>CTF{}, HTB{}, key{}) -> conf 90
  3. semi    (a wrapper that literally contains 'flag' or 'ctf') -> conf 55
  4. guess   (an UPPERCASE event acronym, e.g. CSSA{...})        -> conf 50

The "guess" tier is deliberately narrow: only an all-caps acronym wrapper with
a flag-ish body counts. A generic "any word{...}" pattern is rejected because it
matched ordinary code/markup — `struct Point{x_0}`, `dict{key_1}`, CSS
`div{margin_0}`, LaTeX `\\frac{a_1}` — and produced false flags. Content is also
validated (no newlines, not a placeholder like X{...}).
"""
from __future__ import annotations

import os
import re

# high-confidence, well-known CTF flag wrappers (content excludes newlines)
_NAMED = [
    r"flag\{[^}\n]{1,200}\}",
    r"FLAG\{[^}\n]{1,200}\}",
    r"CTF\{[^}\n]{1,200}\}",
    r"[A-Za-z0-9_]{1,20}CTF\{[^}\n]{1,200}\}",   # picoCTF{}, redpwnCTF{}, ...
    r"HTB\{[^}\n]{1,200}\}",
]
# key{} is a WEAK wrapper: cipher brute-force hits it on random data by chance
# (e.g. key{pgaf }). It is therefore NOT a trusted named wrapper for strict/brute
# sources — it is only matched in plain, un-brute-forced text (see scan_text).
_KEY = re.compile(r"[Kk][Ee][Yy]\{[^}\n]{1,200}\}")
# fallback 1: the wrapper token contains 'flag' or 'ctf'
_SEMI = re.compile(r"(?i)[a-z0-9_]{0,18}(?:flag|ctf)[a-z0-9_]{0,18}\{[^}{\n]{1,200}\}")
# fallback 2: a WRAPPER{content} candidate; _fallback_flag() then decides if it
# is a real custom flag (uppercase acronym + flag-ish body) vs. code/markup.
_FALLBACK = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{1,19})\{([^}\s]{2,100})\}")
_CODE_WORDS = {
    "struct", "class", "enum", "union", "namespace", "if", "for", "while",
    "switch", "function", "void", "int", "char", "main", "return", "else",
    "def", "typedef", "public", "private", "static", "const", "new", "do",
    "try", "catch", "interface", "impl", "fn", "match", "case",
}
_PLACEHOLDER = re.compile(r"^[.\s…xX*?_\-]+$")
# Above this many characters, skip the two low-confidence heuristic tiers
# (semi + fallback): they scan every position of the input (the case-insensitive
# semi tier cost ~7.5 s on an 8 MB blob), while named + custom wrappers stay
# cheap because they are literal-anchored. Real flags in big files are named or
# custom; the guess tiers only matter for small pasted ciphertext/briefings.
_HEURISTIC_MAX = 1_000_000


def _fallback_flag(wrapper: str, content: str) -> bool:
    """Does WRAPPER{content} look like a real custom-format flag (no declared
    format) rather than code/markup?

    Only an UPPERCASE event acronym (CSSA, DUCTF, UIUCTF...) with a plausible,
    flag-ish body qualifies. Lowercase/mixed-case wrappers are deliberately NOT
    guessed: they collide with ordinary code and markup — `struct Point{x_0}`,
    `dict{key_1}`, `set{a_1}`, CSS `div{margin_0}`, LaTeX `\\frac{a_1}` — which
    the old "any underscore/digit → flag" rule turned into false positives.
    Lowercase custom formats (e.g. `sun{...}`) are still caught the right way:
    via CTF_FLAG_FORMAT or a briefing-derived format (conf 100).
    """
    if wrapper.lower() in _CODE_WORDS:
        return False
    letters = sum(c.isalpha() for c in wrapper)
    # wrapper must be an all-caps acronym with ≥2 letters and NO underscore.
    # Real event prefixes are single tokens (CSSA, HTB, DUCTF, UIUCTF); an
    # underscore means a C macro/constant (MAX_BUF, BUF_SIZE), not a flag.
    if not (wrapper.isupper() and letters >= 2 and "_" not in wrapper):
        return False
    # body must be clean flag-ish text, not binary noise. Scanning raw bytes of
    # an image/ELF throws up junk like LK{;ïâ9Wuñ®k} — a 2-letter wrapper with a
    # body full of high/non-ASCII bytes. Require printable ASCII dominated by the
    # usual flag charset, and (as before) at least one lowercase ASCII letter so
    # UPPER_SNAKE constants ({BUF_SIZE}, {FIXME}) are still rejected.
    if len(content) < 3 or not content.isascii():
        return False
    good = sum((c.isalnum() or c in "_-") for c in content)
    if good / len(content) < 0.9:
        return False
    return any("a" <= c <= "z" for c in content)


def _inner(val: str) -> str | None:
    try:
        return val[val.index("{") + 1:val.rindex("}")]
    except ValueError:
        return None


def _valid(val: str) -> bool:
    inner = _inner(val)
    if inner is None:
        return False
    s = inner.strip()
    return bool(s) and not _PLACEHOLDER.match(s)


_FLAG_BODY = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                 "_-+.!@#$%^&*=/:,;()[]<>|~")


def _clean_content(val: str) -> bool:
    """True if WRAPPER{content} has clean, flag-shaped content: no whitespace and
    mostly flag charset. Rejects decoder/brute-force noise like `key{pgaf }` or
    `weird{a b c}`. A declared CTF_FLAG_FORMAT is trusted and bypasses this."""
    inner = _inner(val)
    if inner is None or len(inner) < 2:
        return False
    if any(c.isspace() for c in inner):
        return False
    good = sum(c in _FLAG_BODY for c in inner)
    return good / len(inner) >= 0.7


def scan_text(text: str, strict: bool = False, format_hint: str = "") -> list[dict]:
    """De-duplicated flag candidates ranked by confidence.

    strict=True keeps only custom + named formats (drops the 'semi' fallback) —
    used for noisy sources like XOR brute-force.
    """
    seen: dict[str, dict] = {}

    def add(val: str, kind: str, conf: int):
        if val in seen or not _valid(val):
            return
        # Auto-detected tiers (no declared format) must have clean, space-free,
        # flag-shaped content so decoder/brute noise like key{pgaf } is rejected.
        if kind != "custom" and not _clean_content(val):
            return
        seen[val] = {"flag": val, "kind": kind, "confidence": conf}

    custom = format_hint or os.environ.get("CTF_FLAG_FORMAT")
    if custom:
        try:
            for m in re.finditer(custom, text):
                add(m.group(0), "custom", 100)
        except re.error:
            pass
    # Every built-in wrapper (named/semi/fallback) requires a literal '{'. If the
    # text has none, skip the scans entirely — otherwise the fallback pattern
    # back-scans every position of a large brace-free blob (an 8 MB binary took
    # ~9 s here). Custom formats are already handled above and may be brace-less.
    if "{" in text:
        for p in _NAMED:
            for m in re.finditer(p, text):
                add(m.group(0), "named", 90)
        if not strict and len(text) <= _HEURISTIC_MAX:
            for m in _KEY.finditer(text):
                add(m.group(0), "named", 78)
            for m in _SEMI.finditer(text):
                add(m.group(0), "semi", 55)
            for m in _FALLBACK.finditer(text):
                if _fallback_flag(m.group(1), m.group(2)):
                    add(m.group(0), "guess", 50)

    # drop shorter matches that are substrings of a longer one
    # (e.g. CTF{x} inside picoCTF{x}, flag{x} inside myflag{x})
    vals = list(seen.values())
    allf = [v["flag"] for v in vals]
    vals = [v for v in vals
            if not any(o != v["flag"] and v["flag"] in o for o in allf)]
    return sorted(vals, key=lambda d: -d["confidence"])


def scan_bytes(data: bytes, format_hint: str = "") -> list[dict]:
    return scan_text(data.decode("latin-1", "replace"), format_hint=format_hint)



# runs that are worth trying to decode: long enough to carry a wrapped flag,
# short enough to stay cheap. base64 (std + urlsafe) and hex.
_B64_RUN = re.compile(rb"[A-Za-z0-9+/_-]{16,512}={0,2}")
_HEX_RUN = re.compile(rb"(?:[0-9a-fA-F]{2}){8,256}")


def scan_encoded(data: bytes, max_bytes: int = 16 * 1024 * 1024,
                 max_runs: int = 4000, format_hint: str = "") -> list[dict]:
    """Instant one-level decode sweep: find base64/hex runs, decode them, and
    report any flag that only appears *after* decoding.

    This catches the classic "the flag is base64'd (or hex'd) inside the file"
    trick that a plaintext regex sweep misses — the same idea FlagHunter-style
    watchers use. It is deliberately single-level and bounded; deep/chained
    encodings are still handled by the crypto BFS decoder in the full pipeline.
    Only decoded hits that match a real flag wrapper are returned, so the
    false-positive rate stays near zero.
    """
    import base64
    import binascii

    data = data[:max_bytes]
    out: dict[str, dict] = {}

    def add_from(decoded: bytes, enc: str):
        try:
            text = decoded.decode("latin-1", "replace")
        except Exception:
            return
        for f in scan_text(text, strict=True, format_hint=format_hint):
            val = f["flag"]
            if val not in out:
                out[val] = {**f, "kind": enc, "encoded": True}


    runs = 0
    for m in _B64_RUN.finditer(data):
        if runs >= max_runs:
            break
        runs += 1
        raw = m.group(0)
        s = raw.rstrip(b"=")
        s += b"=" * (-len(s) % 4)
        for alt in (s, s.replace(b"-", b"+").replace(b"_", b"/")):
            try:
                dec = base64.b64decode(alt, validate=False)
            except (binascii.Error, ValueError):
                continue
            if b"{" in dec and b"}" in dec:
                add_from(dec, "base64")
    runs = 0
    for m in _HEX_RUN.finditer(data):
        if runs >= max_runs:
            break
        runs += 1
        try:
            dec = binascii.unhexlify(m.group(0))
        except (binascii.Error, ValueError):
            continue
        if b"{" in dec and b"}" in dec:
            add_from(dec, "hex")
    return sorted(out.values(), key=lambda d: -d["confidence"])


def _printable_ratio(sample: bytes) -> float:
    if not sample:
        return 0.0
    good = sum(1 for c in sample if 9 <= c <= 13 or 32 <= c <= 126)
    return good / len(sample)


def scan_magic(data: bytes, max_bytes: int = 16 * 1024) -> list[dict]:
    """Recursive, multi-codec decode sweep for the instant / watch path.

    Runs KRYPT's full "magic" BFS decoder — base64/32/58/85, ascii85, hex,
    rot13/47, atbash, reverse, morse, binary, decimal, URL-encode, gzip/zlib,
    single-byte *and* crib-based repeating-key XOR, and all 25 Caesar shifts,
    **chained** (e.g. base64 → hex → rot13) — and reports a flag only when it
    appears *after* at least one decode. This is the same engine the full
    pipeline uses; wiring it into the instant sweep means the "paste it and
    capture now" moment gets the strong decoder, not just one level of base64.

    Gated to text-ish input and capped at max_bytes (16 KB — CTF ciphertext is
    small; a recursive BFS over multi-MB blobs would blow up) so it stays
    instant and never churns over binary: a flag base64'd *inside* a big/binary
    file is already caught by the byte-level scan_encoded() run. Strict flag
    matching keeps the false-positive rate at zero.
    """
    data = data[:max_bytes]
    if _printable_ratio(data[:4096]) < 0.85:
        return []
    try:
        from .decoders import magic
    except Exception:
        return []
    try:
        res = magic(data, max_depth=7, max_nodes=300)
    except Exception:
        return []
    if not res.get("found"):
        return []
    chain = "→".join(res.get("path") or []) or "decode"
    out: dict[str, dict] = {}
    for f in res["flags"]:
        out.setdefault(f["flag"], {**f, "kind": chain, "encoded": True})
    return sorted(out.values(), key=lambda d: -d["confidence"])


def scan_file(path: str, max_bytes: int = 64 * 1024 * 1024, format_hint: str = "") -> list[dict]:
    try:
        with open(path, "rb") as fh:
            return scan_bytes(fh.read(max_bytes), format_hint=format_hint)
    except OSError:
        return []



def instant_scan(path: str, max_bytes: int = 64 * 1024 * 1024) -> list[dict]:
    """Fast, dependency-free flag sweep over a single file: plaintext wrappers,
    a byte-level one-level base64/hex decode, PLUS the recursive multi-codec
    decoder (chained base64/32/58/85, hex, rot/xor/caesar, gzip…) over text-ish
    input — de-duplicated and ranked. This is what the real-time watcher fires
    the instant a file appears, so even layered encodings are caught on drop."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes)
    except OSError:
        return []
    seen: dict[str, dict] = {}
    for f in scan_bytes(data) + scan_encoded(data) + scan_magic(data):
        cur = seen.get(f["flag"])
        if not cur or f["confidence"] > cur["confidence"]:
            seen[f["flag"]] = f
    return sorted(seen.values(), key=lambda d: -d["confidence"])
