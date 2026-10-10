"""Deterministic decode-ladder ("magic") — crack layered encodings with no LLM.

A huge share of crypto/misc challenges are just nested transforms: base64 of gzip
of rot13, hex of a xor, etc. A weak model loops forever on these; a breadth-first
search over common reversible transforms cracks them instantly and for free. This
runs in the pre-pass before any brain is consulted, so these are 'instant' wins.
"""
from __future__ import annotations

import base64
import bz2
import codecs
import gzip
import re
import zlib
from collections import Counter, deque
from typing import Optional

from .tools import DEFAULT_FLAG_RE, extract_flags

MAX_OUT = 2_000_000


def _printable_ratio(d: bytes) -> float:
    if not d:
        return 0.0
    ok = sum(1 for b in d if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(d)


# punctuation a real flag's inner text essentially never contains — but which
# xor/caesar/railfence brute-forcing random data throws up constantly. Gating on
# these kills the ladder's false positives (LmAe{d.i.u.m}, em{{iom*2(*Mfy}, …).
_BAN_INNER = set("{}()[]<>|\\`~*=/&;\"' \t.:,")


def plausible_flag(s: str) -> bool:
    """A real flag is clean printable text, overwhelmingly word-chars inside the
    braces. Strict on purpose: it gates the parametric brute hunts (xor/caesar/
    railfence/vigenere), where loose acceptance = submitting transform noise.
    """
    if not s or "{" not in s or not s.endswith("}"):
        return False
    if any(ord(c) < 32 or ord(c) >= 127 for c in s):
        return False
    inner = s[s.index("{") + 1:-1]
    if not (2 <= len(inner) <= 120):
        return False
    if any(c in _BAN_INNER for c in inner):          # structural/shell junk → noise
        return False
    wordish = sum(c.isalnum() or c in "_-" for c in inner)
    if wordish < 0.75 * len(inner):                  # must be mostly [A-Za-z0-9_-]
        return False
    if not any(c.isalpha() for c in inner):          # all digits/punct → not a flag
        return False
    return True


def _good_flags(text: str, pattern: str, prefix: str = "") -> list[str]:
    # context-aware: exclude flags a malicious challenge "announces" or plants
    # next to prompt-injection text (keeps decoding until the real one appears).
    from .tools import _scan, is_placeholder_flag
    clean, _ = _scan(text, pattern)
    out = [f for f in clean if plausible_flag(f) and not is_placeholder_flag(f)]
    if prefix:
        out = [f for f in out if f.lower().startswith(prefix.lower())]
    return out


def _hunt_flags(text: str, pattern: str, prefix: str = "") -> list[str]:
    """Stricter acceptance for the parametric BRUTE hunts (xor/caesar/railfence/
    vigenere). With a known prefix, trust a prefix match. WITHOUT one, a brute
    transform only 'wins' when its OUTPUT basically IS the flag — a flag-shaped
    substring floating in a sea of transform noise (whole-binary xor, stacked
    rot13/atbash) is almost always coincidence, so require the flag to dominate the
    decoded text and the inner to be ≥5 chars."""
    out = _good_flags(text, pattern, prefix)
    if not prefix:
        stripped = (text or "").strip()
        out = [f for f in out
               if len(f[f.index("{") + 1:-1]) >= 5
               and len(f) >= 0.4 * max(1, len(stripped))]
    return out
_B64 = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r")
_B64URL = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=\n\r")
_B32 = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=\n\r")
_HEX = set(b"0123456789abcdefABCDEF \n\r\t")


def _t_b64(d: bytes):
    s = bytes(c for c in d if c not in b" \t\n\r")
    if len(s) < 4 or not set(d) <= _B64:
        return None
    return base64.b64decode(s + b"=" * (-len(s) % 4), validate=False)


def _t_b64url(d: bytes):
    s = bytes(c for c in d if c not in b" \t\n\r")
    if len(s) < 4 or not set(d) <= _B64URL or set(s) <= _B64:
        return None
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def _t_b32(d: bytes):
    s = bytes(c for c in d if c not in b" \t\n\r").upper()
    if len(s) < 8 or not set(d) <= _B32:
        return None
    return base64.b32decode(s + b"=" * (-len(s) % 8))


def _t_hex(d: bytes):
    s = bytes(c for c in d if c not in b" \t\n\r:")
    if len(s) < 4 or len(s) % 2 or not set(d) <= _HEX:
        return None
    return bytes.fromhex(s.decode())


def _t_gzip(d: bytes):
    if d[:2] != b"\x1f\x8b":
        return None
    return gzip.decompress(d)


def _t_zlib(d: bytes):
    if d[:1] not in (b"\x78",):
        return None
    return zlib.decompress(d)


def _t_bz2(d: bytes):
    if d[:3] != b"BZh":
        return None
    return bz2.decompress(d)


def _t_rot13(d: bytes):
    try:
        return codecs.encode(d.decode("ascii"), "rot_13").encode()
    except Exception:
        return None


def _t_reverse(d: bytes):
    return d[::-1]


def _t_url(d: bytes):
    # require real percent-encoding (%XX hex), not a stray '%' — a lone '%' used to
    # "succeed" here and suppress the brute hunts at that node.
    if not re.search(rb"%[0-9a-fA-F]{2}", d):
        return None
    from urllib.parse import unquote_to_bytes
    out = unquote_to_bytes(d)
    return out if out != d else None


def _t_binary(d: bytes):
    s = bytes(c for c in d if c not in b" \t\n\r")
    if len(s) < 8 or len(s) % 8 or set(s) - set(b"01"):
        return None
    return bytes(int(s[i:i+8], 2) for i in range(0, len(s), 8))


def _t_ascii85(d: bytes):
    try:
        out = base64.a85decode(bytes(c for c in d if c not in b" \t\n\r"))
        return out or None
    except Exception:
        return None


_B58 = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58)}


def _t_base58(d: bytes):
    s = bytes(c for c in d if c not in b" \t\n\r")
    if len(s) < 4 or any(c not in _B58_MAP for c in s):
        return None
    num = 0
    for c in s:
        num = num * 58 + _B58_MAP[c]
    out = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip(b"1"))
    return b"\x00" * pad + out


def _t_atbash(d: bytes):
    try:
        t = d.decode("ascii")
    except UnicodeDecodeError:
        return None
    out = []
    for ch in t:
        if "a" <= ch <= "z":
            out.append(chr(ord("z") - (ord(ch) - ord("a"))))
        elif "A" <= ch <= "Z":
            out.append(chr(ord("Z") - (ord(ch) - ord("A"))))
        else:
            out.append(ch)
    return "".join(out).encode()


_MORSE = {".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
          "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
          "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
          "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
          "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
          "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
          "---..": "8", "----.": "9"}


def _t_morse(d: bytes):
    try:
        t = d.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if not t or set(t) - set(".- /\t\n"):
        return None
    words = re.split(r"\s{2,}|/", t)
    out = []
    for w in words:
        out.append("".join(_MORSE.get(ch, "") for ch in w.split()))
    res = " ".join(out).strip()
    return res.encode() if res else None


def _caesar_hunt(d: bytes, pattern: str, prefix: str = ""):
    """Brute all 25 Caesar shifts; accept only a plausible flag."""
    try:
        t = d.decode("ascii")
    except UnicodeDecodeError:
        return None
    for k in range(1, 26):
        shifted = []
        for ch in t:
            if "a" <= ch <= "z":
                shifted.append(chr((ord(ch) - 97 + k) % 26 + 97))
            elif "A" <= ch <= "Z":
                shifted.append(chr((ord(ch) - 65 + k) % 26 + 65))
            else:
                shifted.append(ch)
        flags = _hunt_flags("".join(shifted), pattern, prefix)
        if flags:
            return flags[0], [f"caesar:{k}"]
    return None


def _rail_decode(s: str, rails: int) -> str:
    if rails < 2:
        return s
    pattern = list(range(rails)) + list(range(rails - 2, 0, -1))
    idx = [pattern[i % len(pattern)] for i in range(len(s))]
    order = sorted(range(len(s)), key=lambda i: (idx[i], i))
    res = [""] * len(s)
    for pos, ch in zip(order, s):
        res[pos] = ch
    return "".join(res)


def _railfence_hunt(d: bytes, pattern: str, prefix: str = ""):
    try:
        t = d.decode("ascii")
    except UnicodeDecodeError:
        return None
    for rails in range(2, 11):
        flags = _hunt_flags(_rail_decode(t, rails), pattern, prefix)
        if flags:
            return flags[0], [f"railfence:{rails}"]
    return None


# STRONG: charset/magic-gated, precise — a strong child means "this really decodes".
_STRONG = [
    ("base64", _t_b64), ("base64url", _t_b64url), ("base32", _t_b32),
    ("hex", _t_hex), ("gzip", _t_gzip), ("zlib", _t_zlib), ("bz2", _t_bz2),
    ("url", _t_url), ("binary", _t_binary), ("ascii85", _t_ascii85),
    ("base58", _t_base58), ("morse", _t_morse),
]
# WEAK: always applicable; explored but they do NOT suppress the dead-end hunts.
_WEAK = [("rot13", _t_rot13), ("reverse", _t_reverse), ("atbash", _t_atbash)]


_ENG_FREQ = {'A': 8.17, 'B': 1.49, 'C': 2.78, 'D': 4.25, 'E': 12.70, 'F': 2.23,
             'G': 2.02, 'H': 6.09, 'I': 6.97, 'J': 0.15, 'K': 0.77, 'L': 4.03,
             'M': 2.41, 'N': 6.75, 'O': 7.51, 'P': 1.93, 'Q': 0.10, 'R': 5.99,
             'S': 6.33, 'T': 9.06, 'U': 2.76, 'V': 0.98, 'W': 2.36, 'X': 0.15,
             'Y': 1.97, 'Z': 0.07}


def _ioc(s: str) -> float:
    n = len(s)
    if n < 2:
        return 0.0
    c = Counter(s)
    return sum(v * (v - 1) for v in c.values()) / (n * (n - 1))


def _vig_decrypt(text: str, key: str) -> str:
    out, ki, K = [], 0, len(key)
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 - (ord(key[ki % K]) - 65)) % 26 + 65)); ki += 1
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 - (ord(key[ki % K]) - 65)) % 26 + 97)); ki += 1
        else:
            out.append(ch)
    return "".join(out)


def _vigenere_hunt(d: bytes, pattern: str, prefix: str = ""):
    """Auto-break a keyed Vigenère: find the key length by per-column IoC, recover
    each column's shift by chi-squared against English, then decrypt. Accept only a
    plausible flag. Covers the classic polyalphabetic challenge the ladder missed."""
    try:
        t = d.decode("latin-1")
    except Exception:
        return None
    letters = "".join(c for c in t.upper() if "A" <= c <= "Z")
    n = len(letters)
    if n < 40 or n > 20000 or n / max(1, len(t)) < 0.5:
        return None
    cand = sorted(((sum(_ioc(letters[i::kl]) for i in range(kl)) / kl, kl)
                   for kl in range(1, 17)), reverse=True)
    for avg, kl in cand[:4]:
        if kl > 1 and avg < 0.052:   # not English-like at this length
            continue
        key = []
        for i in range(kl):
            col = letters[i::kl]
            m = len(col)
            best = None
            for k in range(26):
                cc = Counter(chr((ord(ch) - 65 - k) % 26 + 65) for ch in col)
                chi = sum(((cc.get(l, 0) - _ENG_FREQ[l] / 100 * m) ** 2)
                          / (_ENG_FREQ[l] / 100 * m + 1e-9) for l in _ENG_FREQ)
                if best is None or chi < best[0]:
                    best = (chi, k)
            key.append(chr(best[1] + 65))
        ks = "".join(key)
        flags = _hunt_flags(_vig_decrypt(t, ks), pattern, prefix)
        if flags:
            return flags[0], [f"vigenere:{ks}"]
    return None


_AFFINE_A = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]   # a coprime with 26
_AFFINE_AINV = {a: pow(a, -1, 26) for a in _AFFINE_A}


def _affine_hunt(d: bytes, pattern: str, prefix: str = ""):
    """Break an affine cipher E(x)=a·x+b (mod 26) by brute (12×26 keys); a very
    common CTF classical cipher the ladder otherwise can't touch."""
    try:
        t = d.decode("ascii")
    except UnicodeDecodeError:
        return None
    for a in _AFFINE_A:
        ai = _AFFINE_AINV[a]
        for b in range(26):
            out = []
            for ch in t:
                if "a" <= ch <= "z":
                    out.append(chr(ai * ((ord(ch) - 97) - b) % 26 + 97))
                elif "A" <= ch <= "Z":
                    out.append(chr(ai * ((ord(ch) - 65) - b) % 26 + 65))
                else:
                    out.append(ch)
            flags = _hunt_flags("".join(out), pattern, prefix)
            if flags:
                return flags[0], [f"affine:a{a}b{b}"]
    return None


def _xor_hunt(d: bytes, pattern: str, prefix: str = ""):
    """Single-byte XOR brute at the current node; cheap and catches many.

    Only accept when the XOR makes the WHOLE buffer printable — that is what a
    real xor'd flag string looks like, and it rejects coincidental `{...}` noise.
    """
    if len(d) > 100_000:
        return None
    for k in range(1, 256):
        cand = bytes(b ^ k for b in d)
        if _printable_ratio(cand) < 0.97:
            continue
        flags = _hunt_flags(cand.decode("latin-1", "ignore"), pattern, prefix)
        if flags:
            return flags[0], [f"xor:{k:#04x}"]
    return None


def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


# bytes a flag's text is built from — the hard constraint that makes repeating-key
# XOR recovery reliable: every decoded byte of a flag buffer must land in here.
_FLAGBYTES = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                       b"0123456789_-{}")


# common English bigrams — a cheap word-model that separates real plaintext from a
# flag-char coincidence when both are all-lowercase ('deterministic' hits de/te/er/in/
# st/ic; 'reaerministiu' hits rare ae/iu). This is the decisive signal for short keys.
_BIGRAMS = {b: 1.0 for b in (
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as "
    "ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la "
    "ns di fo ho pe ec pr ne ea ea").split()}


def _text_score(s: str) -> float:
    """Reward decodes that read like real flag text. A flag's inner is overwhelmingly
    lowercase+digits+underscore; a WRONG repeating-XOR key emits mixed/uppercase-heavy
    noise. Score lowercase hard, digits/underscore moderately, uppercase barely, and add
    an English-bigram bonus so a real word beats an all-lowercase coincidence."""
    inner = s[s.index("{") + 1:s.rindex("}")] if "{" in s and "}" in s else s
    sc = 0.0
    for c in inner:
        if "a" <= c <= "z":
            sc += 1.6
        elif c.isdigit() or c == "_":
            sc += 1.0
        elif "A" <= c <= "Z":
            sc += 0.25
        else:
            sc += 0.1
    low = inner.lower()
    for i in range(len(low) - 1):
        if low[i:i + 2] in _BIGRAMS:
            sc += 2.2
    return sc


def _col_flag_keys(col: bytes, topn: int) -> list[int]:
    """Single-byte XOR keys that make EVERY byte of this column a valid flag char,
    ranked by how flag-text-like the decoded column reads. Empty → this column can't be
    a pure-flag column under any key (so this keysize is wrong for a pure-flag buffer)."""
    out = []
    for k in range(256):
        if all((b ^ k) in _FLAGBYTES for b in col):
            dec = "".join(chr(b ^ k) for b in col)
            out.append((_text_score(dec), k))
    out.sort(reverse=True)
    return [k for _, k in out[:topn]]


def _similar(a: str, b: str) -> bool:
    """True if two flags are near-variants (same length ±2, ≥80% positions equal) — i.e.
    the same solution off by a stray char, not a competing decode."""
    if abs(len(a) - len(b)) > 2 or not a or not b:
        return False
    same = sum(1 for x, y in zip(a, b) if x == y)
    return same / max(len(a), len(b)) >= 0.8


def _inner_clean(flag: str) -> float:
    """Fraction of a flag's inner that is lowercase/digit/underscore — a real flag is
    ~all of these; a frequency-'recovered' garbage from scrambled data is mixed-case."""
    inner = flag[flag.index("{") + 1:flag.rindex("}")] if "{" in flag and "}" in flag else flag
    if not inner:
        return 0.0
    good = sum(1 for c in inner if c.islower() or c.isdigit() or c == "_")
    return good / len(inner)


def _try_key(d: bytes, key: bytes, pattern: str, prefix: str, out: list,
             guesses: int, certain: bool = False):
    """Decrypt with `key`; append every plausible, prefix-matching flag to `out` as
    (certain, guesses, text_score, flag, recipe). `certain` marks a key the crib fully
    determined (near-certain); otherwise `guesses` discounts a frequency/charset guess."""
    if not key:
        return
    dec = bytes(d[i] ^ key[i % len(key)] for i in range(len(d))).decode("latin-1", "ignore")
    for f in _hunt_flags(dec, pattern, prefix):
        kr = key.decode("latin-1") if _printable_ratio(key) > 0.85 else key.hex()
        out.append((certain, guesses, _text_score(f), f, [f"xor-repeat:{kr}"]))


def _keysizes(d: bytes, n: int) -> list[int]:
    hi = min(40, n // 2)
    if hi < 2:
        return []
    sizes = list(range(2, hi + 1))
    if n > 200 and len(sizes) > 14:               # Hamming ranking is only reliable on
        # enough ciphertext; on a short buffer it drops the true keysize, so try them all
        def _ks_score(ks):
            blocks = [d[i:i + ks] for i in range(0, ks * 4, ks) if len(d[i:i + ks]) == ks]
            if len(blocks) < 2:
                return 9.9
            ds = [_hamming(blocks[j], blocks[j + 1]) / ks for j in range(len(blocks) - 1)]
            return sum(ds) / len(ds)
        sizes.sort(key=_ks_score)
        sizes = sizes[:14]
    return sizes


def _recover_pure_flag(d: bytes, ks: int, crib: bytes, pattern: str, prefix: str, out: list):
    """The whole buffer is flag XOR repeating-key. Every column must decode to flag
    chars; crib pins the prefix columns exactly. Product over the (few) ambiguous
    columns, bounded. This is the dominant CTF shape (ciphertext == flag ^ key)."""
    cols = [d[i::ks] for i in range(ks)]
    anchored = {}
    for i in range(min(len(crib), len(d))):       # crib pins key[i % ks] exactly
        idx = i % ks
        kb = d[i] ^ crib[i]
        if idx in anchored and anchored[idx] != kb:
            return                                # inconsistent → wrong ks for offset 0
        anchored[idx] = kb
    choices, combos = [], 1
    free = ks - len(anchored)
    for i in range(ks):
        if i in anchored:
            choices.append([anchored[i]])
            continue
        cand = _col_flag_keys(cols[i], 5)
        if not cand:
            return                                # a column can't be pure flag → skip ks
        choices.append(cand)
        combos *= len(cand)
    if combos > 20000:
        choices = [c[:1] for c in choices]        # keep it bounded: best-only fallback
    from itertools import product
    certain = (free == 0 and len(crib) > 0)       # crib fully determined the key
    for combo in product(*choices):
        _try_key(d, bytes(combo), pattern, prefix, out, free, certain)


def _english_fit(dec: bytes) -> Optional[float]:
    """Likelihood a decoded column is English text: spaces + lowercase + letter
    frequency, hard-penalised for non-printable. None if the column can't be text at
    all. This is the classic single-byte-XOR scorer used to break repeating-key XOR on
    readable plaintext (a flag embedded in a sentence)."""
    s = 0.0
    for x in dec:
        if x == 32:
            s += 4
        elif 97 <= x <= 122:
            s += _ENG_FREQ.get(chr(x).upper(), 0.2)
        elif 65 <= x <= 90:
            s += _ENG_FREQ.get(chr(x), 0.2) * 0.4
        elif 48 <= x <= 57 or x in (46, 44, 95, 45, 33, 39, 123, 125):
            s += 0.4
        elif x in (9, 10, 13):
            s += 0.2
        else:
            return None                           # non-printable → not this key
    return s


def _recover_english(d: bytes, ks: int, pattern: str, prefix: str, out: list):
    """Break repeating-key XOR over readable text: solve each column as the single-byte
    XOR that reads most like English, decrypt the whole buffer, and keep any plausible
    prefix-matching flag. Handles a flag embedded in a sentence, where enough bytes per
    column make frequency analysis decisive (the cryptopals method)."""
    cols = [d[i::ks] for i in range(ks)]
    key = bytearray(ks)
    for i, col in enumerate(cols):
        best = None
        for k in range(256):
            fit = _english_fit(bytes(b ^ k for b in col))
            if fit is not None and (best is None or fit > best[0]):
                best = (fit, k)
        if best is None:
            return                                # some column can't be text → not this ks
        key[i] = best[1]
    _try_key(d, bytes(key), pattern, prefix, out, 0)


def _repeating_xor_hunt(d: bytes, pattern: str, prefix: str = ""):
    """Break repeating-key (multi-byte) XOR — the classic the single-byte hunt can't
    touch. Keysize by normalised Hamming distance; two recovery strategies feed one
    candidate pool: (1) flag-charset constraint for a pure-flag buffer (ciphertext == flag
    ^ key, the dominant CTF shape), (2) English frequency for a flag embedded in readable
    text (the cryptopals method). Returns a flag only when one candidate is confident —
    fully crib-determined, or a clean flag clearly ahead of the next distinct decode — so
    a short coincidence never short-circuits the ladder and a genuinely ambiguous buffer
    abstains (lets the agent loop take over) rather than emit a wrong flag."""
    n = len(d)
    if n < 6 or n > 20000:
        return None
    # repeating-key XOR is recovered from statistics, so WITHOUT a known flag prefix
    # (crib) it is guesswork that invents flag-shaped strings from structured binary.
    # Require the format: the campaign/known-format path always supplies it, and this
    # keeps the prefix-less ladder at zero false positives (its hard-won discipline).
    if not prefix:
        return None
    sizes = _keysizes(d, n)
    if not sizes:
        return None
    crib = (prefix + "{").encode("latin-1", "ignore")

    cands: list = []
    for ks in sizes:
        _recover_pure_flag(d, ks, crib, pattern, prefix, cands)   # pure-flag buffer
        _recover_english(d, ks, pattern, prefix, cands)           # flag in English text
    if not cands:
        return None

    def rank(c):                                  # certain first, then score minus guesses
        certain, guesses, score, *_ = c
        return (1 if certain else 0) * 1000 + score - 2.0 * guesses

    best_by_flag: dict = {}
    for c in cands:
        if c[3] not in best_by_flag or rank(c) > rank(best_by_flag[c[3]]):
            best_by_flag[c[3]] = c
    ranked = sorted(best_by_flag.values(), key=rank, reverse=True)
    certain, guesses, score, flag, recipe = ranked[0]

    if certain:                                   # crib fully determined the key
        return flag, recipe
    # a frequency/charset guess must read like a real flag (clean, not a short fragment)
    # and clearly beat the best STRUCTURALLY DIFFERENT decode — a 1-2 char variant of the
    # winner is the same solution, not a competitor. If a genuinely different long clean
    # flag is nearly as good, the buffer is ambiguous → abstain, let the agent loop take
    # over rather than submit a possibly-wrong flag.
    inner_len = len(flag[flag.index("{") + 1:flag.rindex("}")])
    if score < 16 or inner_len < 8 or _inner_clean(flag) < 0.8:
        return None
    for other in ranked[1:]:
        if not _similar(flag, other[3]):          # first genuinely different competitor
            if rank(ranked[0]) - rank(other) < 8:
                return None
            break
    return flag, recipe


def _is_prose(d: bytes) -> bool:
    """A readable text DOCUMENT (challenge prose), not an isolated ciphertext blob. Brute
    ciphers (caesar/xor/affine/vigenere/repeating-xor) must not run on a document: the
    flag there is either plaintext (found directly) or behind a weak transform the BFS
    already explores, and bruting the whole document only invents false positives."""
    if len(d) < 24 or _printable_ratio(d) < 0.92:
        return False
    if d.count(b" ") + d.count(b"\n") + d.count(b"\t") < 2:
        return False
    try:
        words = re.split(r"\s+", d.decode("latin-1"))
    except Exception:
        return False
    return sum(1 for w in words if len(w) >= 2 and w.isalpha()) >= 3


def magic(data: bytes, pattern: str = DEFAULT_FLAG_RE, max_depth: int = 6,
          prefix: str = "") -> Optional[tuple[str, list[str]]]:
    """BFS over nested transforms. Returns (flag, recipe_path) or None.

    `prefix` (e.g. 'flag') makes it keep decoding past a plausible-but-wrong
    intermediate (like a rot13'd flag) until the real prefix appears.
    """
    seen: set[bytes] = set()
    q: deque[tuple[bytes, list[str]]] = deque([(data, [])])
    while q:
        cur, path = q.popleft()
        txt = cur.decode("latin-1", "ignore")
        flags = _good_flags(txt, pattern, prefix)
        if flags:
            return flags[0], path
        if len(path) >= max_depth:
            continue
        key = cur[:120]
        if key in seen:
            continue
        seen.add(key)

        strong = []
        for name, fn in _STRONG:
            try:
                out = fn(cur)
            except Exception:
                continue
            if not out or out == cur or len(out) > MAX_OUT:
                continue
            strong.append((out, path + [name]))
        weak = []
        for name, fn in _WEAK:
            try:
                out = fn(cur)
            except Exception:
                continue
            if not out or out == cur or len(out) > MAX_OUT:
                continue
            weak.append((out, path + [name]))

        q.extend(strong)
        q.extend(weak)
        # Brute the parametric layers (xor/caesar/railfence/vigenere/repeating-xor) ONLY
        # on terminal data — a node with no STRONG decode. On an encoded parent (valid
        # hex/base64 text) a brute hunt manufactures a flag-shaped false positive before
        # the real decoded child is ever reached, so decode first and brute what's left.
        # ...and not after a weak scramble (rot13/reverse/atbash): bruting weak-scrambled
        # data lets every hunt invent confident-looking garbage (e.g. rot13→xor on a
        # random token yields a spurious word{…}); the weak transforms are reversible, so
        # a genuine cipher-after-weak is still caught by bruting the raw input at the root.
        weak_path = any(w in path for w in ("rot13", "reverse", "atbash"))
        if not strong and not weak_path and not _is_prose(cur):
            for hunt in (_xor_hunt, _repeating_xor_hunt, _caesar_hunt,
                         _affine_hunt, _railfence_hunt, _vigenere_hunt):
                h = hunt(cur, pattern, prefix)
                if h:
                    return h[0], path + h[1]
        if len(seen) > 6000:
            break
    return None


def _is_encodedish(t: str) -> bool:
    """A token that looks like ciphertext (base64/hex/base32/…), not prose: no spaces,
    long, almost all from an encoding charset, and not a plain lowercase word."""
    if len(t) < 16 or any(c.isspace() for c in t):
        return False
    enc = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-")
    if sum(c in enc for c in t) / len(t) < 0.95:
        return False
    has_digit = any(c.isdigit() for c in t)
    has_mixed = any(c.islower() for c in t) and any(c.isupper() for c in t)
    has_sym = any(c in "+/=" for c in t)
    return has_digit or has_mixed or has_sym      # a plain word is not "encoded"


def _candidate_tokens(data: bytes) -> list[bytes]:
    """The encoded blob(s) a pasted challenge buries in prose — whitespace-separated
    runs (and whole stripped lines) that look like ciphertext."""
    out, seen = [], set()
    for chunk in re.split(rb"[\s]+", data):
        s = chunk.strip(b"\"'`.,:;()[]<>")
        if s in seen or not (16 <= len(s) <= 1_000_000):
            continue
        try:
            t = s.decode("ascii")
        except UnicodeDecodeError:
            continue
        if _is_encodedish(t):
            out.append(s)
            seen.add(s)
    return out


def magic_files(workdir: str, pattern: str = DEFAULT_FLAG_RE, prefix: str = ""):
    """Run the ladder on every file in the workdir. Tries each file whole, then the
    encoded tokens embedded in it (so a challenge PASTED as prose + ciphertext still
    cracks). Returns (flag, file, recipe)."""
    from pathlib import Path
    for f in sorted(Path(workdir).rglob("*")):
        if not f.is_file() or f.stat().st_size > 5_000_000:
            continue
        try:
            data = f.read_bytes()
        except Exception:
            continue
        # Try the clean encoded tokens FIRST — a brute hunt on a whole prose-plus-
        # ciphertext file can invent a flag, but each extracted blob is clean ciphertext
        # where decoding is reliable. Only when the flag format is known, though: without
        # a prefix a brute on an isolated token coincidentally hits, so prefix-less we
        # stay on whole-file decoding and keep the ladder's zero false positives.
        if prefix:
            for tok in _candidate_tokens(data):
                hit = magic(tok, pattern, prefix=prefix)
                if hit:
                    return hit[0], str(f.relative_to(workdir)) + " (token)", hit[1]
        hit = magic(data, pattern, prefix=prefix)
        if hit:
            return hit[0], str(f.relative_to(workdir)), hit[1]
    return None
