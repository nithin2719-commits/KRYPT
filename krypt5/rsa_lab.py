"""Deterministic RSA specialist — the decode-ladder's equivalent for the single
most common CTF crypto category.

A weak brain fumbles the number theory (wrong modular inverse, forgets lcm, loops
on Fermat). This module parses n/e/c (and p/q/d/dp, PEM public keys, ciphertext in
.bin/.enc files) straight out of the challenge text and files, then runs the
standard attack suite with correct, fast arithmetic:

  given factors · small-e e-th root (+k·n) · Fermat close primes · Pollard p-1 ·
  Pollard rho · sympy factorint (budgeted) · factordb lookup · Wiener small-d ·
  common-modulus · Håstad broadcast · shared-factor batch-GCD · dp CRT-leak.

Everything is deterministic and runs before any LLM is consulted, so a textbook
RSA challenge is an instant, free, byte-correct win. Each factorer is wall-clock
budgeted so the pre-pass can never hang the pipeline.
"""
from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .recipes import plausible_flag
from .tools import DEFAULT_FLAG_RE, extract_flags, is_placeholder_flag, is_self_labeled_decoy

try:
    import gmpy2
    _HAVE_GMPY = True
except Exception:          # pragma: no cover
    _HAVE_GMPY = False


# ---------------------------------------------------------------------------
# small arithmetic helpers (gmpy2 when present, pure-python fallback)
# ---------------------------------------------------------------------------
def _iroot(x: int, n: int) -> tuple[int, bool]:
    """Integer n-th root; returns (root, is_exact)."""
    if x < 0:
        return 0, False
    if _HAVE_GMPY:
        r, exact = gmpy2.iroot(gmpy2.mpz(x), n)
        return int(r), bool(exact)
    if x == 0:
        return 0, True
    lo, hi = 0, 1 << ((x.bit_length() + n - 1) // n + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** n <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo, lo ** n == x


def _isqrt(x: int) -> int:
    return int(gmpy2.isqrt(x)) if _HAVE_GMPY else math.isqrt(x)


def _inv(a: int, m: int) -> Optional[int]:
    try:
        return pow(a, -1, m)
    except ValueError:
        return None


def _long_to_bytes(n: int) -> bytes:
    if n <= 0:
        return b""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


# ---------------------------------------------------------------------------
# parameter extraction
# ---------------------------------------------------------------------------
_INT = r"(0x[0-9a-fA-F]+|[0-9]{2,})"


def _to_int(tok: str) -> Optional[int]:
    tok = tok.strip().replace("_", "").replace(" ", "")
    try:
        return int(tok, 16) if tok.lower().startswith("0x") else int(tok)
    except ValueError:
        return None


def _grab(text: str, names: Iterable[str]) -> list[int]:
    """All integers assigned to any of `names` (n=.., e :..,  C = 0x..)."""
    out: list[int] = []
    alt = "|".join(re.escape(x) for x in names)
    for m in re.finditer(rf"(?<![A-Za-z0-9_])(?:{alt})\s*[=:]\s*{_INT}", text):
        v = _to_int(m.group(1))
        if v is not None and v not in out:
            out.append(v)
    return out


@dataclass
class Bundle:
    ns: list[int] = field(default_factory=list)
    es: list[int] = field(default_factory=list)
    cs: list[int] = field(default_factory=list)
    ps: list[int] = field(default_factory=list)
    qs: list[int] = field(default_factory=list)
    ds: list[int] = field(default_factory=list)
    dps: list[int] = field(default_factory=list)
    phis: list[int] = field(default_factory=list)

    def has_rsa(self) -> bool:
        # need at least a modulus (or two factors) and a ciphertext to do anything
        return bool(self.cs) and bool(self.ns or (self.ps and self.qs))


def parse_params(text: str) -> Bundle:
    b = Bundle()
    b.ns = _grab(text, ["n", "N", "modulus"])
    b.es = _grab(text, ["e", "E", "exponent", "pubexp"]) or []
    b.cs = _grab(text, ["c", "C", "ct", "ciphertext", "cipher", "enc", "encrypted"])
    # numbered variants c1/c2, e1/e2, n1/n2 for common-modulus / broadcast
    for m in re.finditer(rf"(?<![A-Za-z0-9_])c[_]?\d\s*[=:]\s*{_INT}", text):
        v = _to_int(m.group(1))
        if v is not None and v not in b.cs:
            b.cs.append(v)
    for m in re.finditer(rf"(?<![A-Za-z0-9_])e[_]?\d\s*[=:]\s*{_INT}", text):
        v = _to_int(m.group(1))
        if v is not None and v not in b.es:
            b.es.append(v)
    for m in re.finditer(rf"(?<![A-Za-z0-9_])n[_]?\d\s*[=:]\s*{_INT}", text):
        v = _to_int(m.group(1))
        if v is not None and v not in b.ns:
            b.ns.append(v)
    b.ps = _grab(text, ["p", "P"])
    b.qs = _grab(text, ["q", "Q"])
    b.ds = _grab(text, ["d", "D", "privexp"])
    b.dps = _grab(text, ["dp", "dP", "d_p"])
    b.phis = _grab(text, ["phi", "φ", "totient", "lambda"])
    if not b.es:
        b.es = [65537, 3]         # overwhelming CTF defaults
    return b


def _load_pem(workdir: str, b: Bundle) -> None:
    """Pull (n,e) out of any PEM/DER public or private key in the workdir."""
    try:
        from Crypto.PublicKey import RSA
    except Exception:
        return
    for f in Path(workdir).rglob("*"):
        if not f.is_file() or f.stat().st_size > 200_000:
            continue
        try:
            data = f.read_bytes()
        except Exception:
            continue
        if b"BEGIN" not in data and not f.suffix.lower() in (".pem", ".pub", ".der", ".key"):
            continue
        try:
            k = RSA.import_key(data)
        except Exception:
            continue
        if k.n not in b.ns:
            b.ns.append(k.n)
        if k.e not in b.es:
            b.es.insert(0, k.e)
        if k.has_private():
            if k.d not in b.ds:
                b.ds.append(k.d)
            for pr in (k.p, k.q):
                if pr not in b.ps and pr not in b.qs:
                    b.ps.append(pr)


def _load_cipher_files(workdir: str, b: Bundle) -> None:
    """Ciphertext frequently ships as raw bytes in flag.enc / cipher.bin."""
    for f in Path(workdir).rglob("*"):
        if not f.is_file():
            continue
        nm = f.name.lower()
        if not (nm.endswith((".enc", ".bin", ".cipher", ".ct")) or "cipher" in nm
                or "encrypted" in nm):
            continue
        try:
            raw = f.read_bytes()
        except Exception:
            continue
        if 0 < len(raw) <= 2048:
            v = int.from_bytes(raw, "big")
            if v and v not in b.cs:
                b.cs.append(v)


# ---------------------------------------------------------------------------
# factorisation attacks (each wall-clock budgeted)
# ---------------------------------------------------------------------------
def _fermat(n: int, budget: float = 3.0) -> Optional[int]:
    """Close-prime factorisation p≈q."""
    if n % 2 == 0:
        return 2
    a = _isqrt(n)
    if a * a < n:
        a += 1
    t0 = time.time()
    while time.time() - t0 < budget:
        b2 = a * a - n
        b = _isqrt(b2)
        if b * b == b2:
            p = a - b
            if 1 < p < n and n % p == 0:
                return p
        a += 1
    return None


def _pollard_pm1(n: int, budget: float = 3.0, B: int = 100_000) -> Optional[int]:
    a = 2
    t0 = time.time()
    j = 2
    while j < B and time.time() - t0 < budget:
        a = pow(a, j, n)
        if j % 64 == 0:
            d = math.gcd(a - 1, n)
            if 1 < d < n:
                return d
        j += 1
    d = math.gcd(a - 1, n)
    return d if 1 < d < n else None


def _pollard_rho(n: int, budget: float = 6.0) -> Optional[int]:
    """Brent's variant of Pollard's rho — ~25% fewer gcds, much faster in practice."""
    if n % 2 == 0:
        return 2
    import random as _r
    t0 = time.time()
    while time.time() - t0 < budget:
        y, c, mdist = _r.randrange(1, n), _r.randrange(1, n), 128
        x = y
        g = q = 1
        r = 1
        while g == 1 and time.time() - t0 < budget:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(mdist, r - k)):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                g = math.gcd(q, n)
                k += mdist
            r *= 2
        if g == n:
            g = 1
            while g == 1:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
        if 1 < g < n:
            return g
    return None


def _sympy_factor(n: int, budget: float = 6.0) -> Optional[int]:
    try:
        from sympy import factorint
    except Exception:
        return None
    try:
        # small/medium moduli: full factorisation is fast and complete.
        # large n: cap trial division so we don't stall (rho/p-1 handle the rest).
        kw = {} if n.bit_length() <= 190 else {"limit": 5_000_000}
        f = factorint(n, **kw)
        for p in f:
            if 1 < p < n:
                return int(p)
    except Exception:
        pass
    return None


def _factordb(n: int, timeout: float = 6.0) -> Optional[int]:
    """Look n up on factordb.com (public factoring DB — a factorisation, not a
    challenge hint). Best-effort; silent on any network failure."""
    try:
        import json
        import urllib.request
        req = urllib.request.Request(
            f"http://factordb.com/api?query={n}",
            headers={"User-Agent": "KRYPT"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
        factors = []
        for base, _exp in data.get("factors", []):
            factors.append(int(base))
        for p in factors:
            if 1 < p < n:
                return p
    except Exception:
        pass
    return None


def factor(n: int, allow_net: bool = True, deadline: float = 0.0) -> Optional[tuple[int, int]]:
    """Return (p, q) for a semiprime n, or None. Tries cheap→costly, and stops once
    `deadline` (an absolute time.time()) passes so one hard modulus can't run away."""
    if n < 4:
        return None
    for p in (2, 3, 5, 7, 11, 13):
        if n % p == 0:
            return p, n // p

    def left(cap):   # time left before the deadline, capped
        if not deadline:
            return cap
        return max(0.0, min(cap, deadline - time.time()))

    # small/medium moduli: let sympy finish it outright first (fast + complete)
    if n.bit_length() <= 190 and left(8.0) > 0.5:
        p = _sympy_factor(n, min(8.0, left(8.0)))
        if p and 1 < p < n and n % p == 0:
            return p, n // p
    for fn, cap in ((_fermat, 3.0), (_pollard_pm1, 3.0),
                    (_pollard_rho, 6.0), (_sympy_factor, 6.0)):
        if deadline and time.time() > deadline:
            return None
        budget = left(cap)
        if budget < 0.3:
            return None
        p = fn(n, budget)
        if p and 1 < p < n and n % p == 0:
            return p, n // p
    if allow_net and (not deadline or time.time() < deadline):
        p = _factordb(n)
        if p and 1 < p < n and n % p == 0:
            return p, n // p
    return None


# ---------------------------------------------------------------------------
# decryption + non-factoring attacks
# ---------------------------------------------------------------------------
def _decrypt_with_factors(n: int, e: int, c: int, p: int, q: int) -> Optional[bytes]:
    phi = (p - 1) * (q - 1)
    lam = phi // math.gcd(p - 1, q - 1)
    d = _inv(e, lam) or _inv(e, phi)
    if d is None:
        return None
    return _long_to_bytes(pow(c, d, n))


def _decrypt_with_d(n: int, c: int, d: int) -> bytes:
    return _long_to_bytes(pow(c, d, n))


def _small_e_root(n: int, e: int, c: int, kmax: int = 20000) -> Iterable[bytes]:
    """m^e = c (no mod wrap): plain e-th root, trying c + k·n for small k."""
    if e > 7:
        return
    for k in range(0, kmax):
        r, exact = _iroot(c + k * n, e)
        if exact:
            yield _long_to_bytes(r)
            return


def _wiener(n: int, e: int, c: int) -> Optional[bytes]:
    """Wiener's attack — tiny private exponent d (continued-fraction convergents)."""
    def cont_frac(a, b):
        while b:
            q = a // b
            yield q
            a, b = b, a - q * b

    def convergents(cf):
        # standard numerator/denominator recurrence (h,k); yields (numerator, denom)
        h2, h1 = 0, 1
        k2, k1 = 1, 0
        for q in cf:
            h = q * h1 + h2; h2, h1 = h1, h
            k = q * k1 + k2; k2, k1 = k1, k
            yield h, k

    for k, d in convergents(cont_frac(e, n)):
        if k == 0 or d == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # solve x^2 - (n - phi + 1) x + n = 0
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        t = _isqrt(disc)
        if t * t != disc:
            continue
        if (s + t) % 2:
            continue
        return _long_to_bytes(pow(c, d, n))
    return None


def _common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> Optional[bytes]:
    """Same n, two exponents, gcd(e1,e2)=1 → recover m with no factoring."""
    g = math.gcd(e1, e2)
    if g != 1:
        return None
    _, a, b = _egcd(e1, e2)
    m1 = pow(c1, a, n) if a >= 0 else pow(_inv(c1, n) or 0, -a, n)
    m2 = pow(c2, b, n) if b >= 0 else pow(_inv(c2, n) or 0, -b, n)
    if m1 == 0 or m2 == 0:
        return None
    return _long_to_bytes((m1 * m2) % n)


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x, y = _egcd(b, a % b)
    return g, y, x - (a // b) * y


def _hastad(ns: list[int], cs: list[int], e: int) -> Optional[bytes]:
    """Håstad broadcast: same m sent to e recipients under exponent e → CRT + root."""
    if len(ns) < e or len(cs) < e:
        return None
    ns, cs = ns[:e], cs[:e]
    N = 1
    for x in ns:
        N *= x
    total = 0
    for ni, ci in zip(ns, cs):
        Ni = N // ni
        inv = _inv(Ni % ni, ni)
        if inv is None:
            return None
        total = (total + ci * Ni * inv) % N
    r, exact = _iroot(total, e)
    return _long_to_bytes(r) if exact else None


def _dp_leak(n: int, e: int, c: int, dp: int) -> Optional[bytes]:
    """CRT leak: given dp = d mod (p-1), recover p and decrypt."""
    for g in range(2, 100):
        x = pow(g, e * dp - 1, n)
        p = math.gcd(x - 1, n)
        if 1 < p < n and n % p == 0:
            q = n // p
            return _decrypt_with_factors(n, e, c, p, q)
    return None


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------
def _scan(cands: Iterable[bytes], pattern: str, prefix: str) -> Optional[tuple[str, str]]:
    """Return (flag, method_note) from any candidate plaintext, with the same
    gating the ladder uses (plausible, not a placeholder/decoy, prefix match)."""
    for note, blob in cands:
        if not blob:
            continue
        for enc in ("utf-8", "latin-1"):
            try:
                text = blob.decode(enc, "ignore")
            except Exception:
                continue
            for fl in extract_flags(text, pattern):
                if not plausible_flag(fl):
                    continue
                if is_placeholder_flag(fl) or is_self_labeled_decoy(fl):
                    continue
                if prefix and not fl.lower().startswith(prefix.lower()):
                    continue
                return fl, note
        # printable but no brace-flag, and a prefix was requested → keep looking
    return None


def _candidate_plaintexts(b: Bundle, allow_net: bool,
                          deadline: float = 0.0) -> Iterable[tuple[str, bytes]]:
    e0 = b.es[0] if b.es else 65537
    cs = b.cs or []

    # 0. factors or d handed to us directly
    if b.ns and b.ds:
        for n in b.ns:
            for d in b.ds:
                for c in cs:
                    yield "given-d", _decrypt_with_d(n, c, d)
    if b.ps and b.qs:
        p, q = b.ps[0], b.qs[0]
        n = p * q
        for e in b.es:
            for c in cs:
                out = _decrypt_with_factors(n, e, c, p, q)
                if out:
                    yield "given-factors", out
    if b.ps and b.ns:            # one factor given
        for n in b.ns:
            for p in b.ps:
                if 1 < p < n and n % p == 0:
                    q = n // p
                    for e in b.es:
                        for c in cs:
                            out = _decrypt_with_factors(n, e, c, p, q)
                            if out:
                                yield "given-factor", out

    # 1. small-e e-th root (no modulus wrap)
    for e in b.es:
        for n in (b.ns or [0]):
            for c in cs:
                for blob in _small_e_root(n or c, e, c):
                    yield f"small-e-root(e={e})", blob

    # 2. common modulus
    if b.ns and len(b.es) >= 2 and len(cs) >= 2:
        n = b.ns[0]
        out = _common_modulus(n, b.es[0], cs[0], b.es[1], cs[1])
        if out:
            yield "common-modulus", out

    # 3. Håstad broadcast (same small e across ≥e moduli)
    if len(b.ns) >= 3 and len(cs) >= 3:
        out = _hastad(b.ns, cs, e0 if e0 <= 7 else 3)
        if out:
            yield "hastad-broadcast", out

    # 4. shared-factor batch GCD across moduli
    if len(b.ns) >= 2:
        for i in range(len(b.ns)):
            for j in range(i + 1, len(b.ns)):
                g = math.gcd(b.ns[i], b.ns[j])
                if 1 < g < b.ns[i]:
                    for idx, n in ((i, b.ns[i]), (j, b.ns[j])):
                        p = g
                        q = n // p
                        for e in b.es:
                            for c in cs:
                                out = _decrypt_with_factors(n, e, c, p, q)
                                if out:
                                    yield "shared-factor-gcd", out

    # 5. dp CRT leak
    if b.ns and b.dps and cs:
        for n in b.ns:
            for dp in b.dps:
                out = _dp_leak(n, e0, cs[0], dp)
                if out:
                    yield "dp-crt-leak", out

    # 6. Wiener small-d
    if b.ns and cs:
        for n in b.ns:
            out = _wiener(n, e0, cs[0])
            if out:
                yield "wiener", out

    # 7. general factorisation of each modulus → decrypt (the only slow part;
    # bounded by the overall deadline so a big balanced semiprime can't stall us).
    for n in (b.ns or []):
        if deadline and time.time() > deadline:
            return
        pq = factor(n, allow_net=allow_net, deadline=deadline)
        if pq:
            p, q = pq
            for e in b.es:
                for c in cs:
                    out = _decrypt_with_factors(n, e, c, p, q)
                    if out:
                        yield "factored", out


def solve_rsa(text: str, pattern: str = DEFAULT_FLAG_RE, prefix: str = "",
              allow_net: bool = True, workdir: str = None,
              time_budget: float = 25.0) -> Optional[tuple[str, str]]:
    """Parse RSA params out of text (+ PEM/cipher files in workdir) and run the
    attack suite. Returns (flag, method) or None. The whole pass is bounded by
    `time_budget` so a genuine (unfactorable) modulus can't stall the pipeline —
    the fast attacks still all run; only the general factoring is time-capped."""
    b = parse_params(text)
    if workdir:
        _load_pem(workdir, b)
        _load_cipher_files(workdir, b)
    if not b.has_rsa():
        return None
    deadline = time.time() + time_budget if time_budget else 0.0
    return _scan(_candidate_plaintexts(b, allow_net, deadline), pattern, prefix)


def rsa_attack_files(workdir: str, challenge: str = "",
                     pattern: str = DEFAULT_FLAG_RE, prefix: str = "",
                     allow_net: bool = True,
                     time_budget: float = 25.0) -> Optional[tuple[str, str]]:
    """Gather challenge text + every text file in the workdir and run solve_rsa."""
    parts = [challenge or ""]
    for f in sorted(Path(workdir).rglob("*")):
        if not f.is_file() or f.stat().st_size > 200_000:
            continue
        try:
            parts.append(f.read_text("latin-1"))
        except Exception:
            continue
    text = "\n".join(parts)
    return solve_rsa(text, pattern, prefix, allow_net=allow_net, workdir=workdir,
                     time_budget=time_budget)
