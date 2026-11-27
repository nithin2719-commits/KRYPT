#!/usr/bin/env python3
"""CRC32 solver — preimage brute-force, multi-chunk flag recovery, exact match,
and byte-forging. A recurring CTF primitive: a flag (or its chunks) handed over
only as CRC32 checksums, or a file whose CRC must be forged to a target.

Features
--------
* Preimage brute-force: given a CRC32, recover the short string that produced it
  (bounded charset + length + wall-clock budget — pure `zlib.crc32`, no deps).
* Multi-chunk flag recovery: a list of CRC32 values is almost always a flag split
  into fixed-width blocks; brute each block and concatenate into the flag.
* Exact match / verify: compute and compare CRC32 of candidates.
* Forge: compute 4 bytes to append to data so its CRC32 equals a target, via a
  correct GF(2) linear solve (verified before it is returned).

    python3 crc_solve.py <file-or-text>
"""
from __future__ import annotations

import itertools
import os
import re
import string
import sys
import time
import zlib
from typing import Any, Optional

try:
    from .registry import register_solver, SolverContext
except ImportError:  # running as a standalone script
    register_solver = None  # type: ignore
    SolverContext = None  # type: ignore

# Default brute-force charset for flag chunks (override via $KRYPT_CRC_CHARSET).
_DEFAULT_CHARSET = string.ascii_letters + string.digits + "_{}!?.-@#$%&+"
_MAXLEN = int(os.environ.get("KRYPT_CRC_MAXLEN", "4"))
_BUDGET = float(os.environ.get("KRYPT_CRC_BUDGET", "25"))  # seconds per CRC target


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def crc32_brute(target: int, charset: str = "", max_len: int = _MAXLEN,
                budget: float = _BUDGET) -> Optional[str]:
    """Recover the shortest string whose CRC32 == target, within time budget."""
    charset = charset or os.environ.get("KRYPT_CRC_CHARSET", _DEFAULT_CHARSET)
    target &= 0xFFFFFFFF
    deadline = time.time() + budget
    cs = charset.encode("latin-1", "ignore")
    for length in range(1, max_len + 1):
        for combo in itertools.product(cs, repeat=length):
            if crc32(bytes(combo)) == target:
                return bytes(combo).decode("latin-1")
        if time.time() > deadline:
            break
    return None


def crc32_forge(data: bytes, target: int) -> Optional[bytes]:
    """Return 4 bytes to append to `data` so crc32(data+ret) == target.

    CRC32 is affine in the appended bits: probe the 32 bit-contributions, then
    solve the GF(2) linear system. Verified before returning, so a wrong result
    is never emitted."""
    target &= 0xFFFFFFFF
    c0 = crc32(data + b"\x00\x00\x00\x00")
    cols = []
    for bit in range(32):
        p = bytearray(4)
        p[bit // 8] |= 1 << (bit % 8)
        cols.append(crc32(data + bytes(p)) ^ c0)
    rhs = target ^ c0
    # A[out_bit][in_bit]; solve A x = rhs over GF(2).
    rows = []
    for out_bit in range(32):
        row = 0
        for in_bit in range(32):
            if (cols[in_bit] >> out_bit) & 1:
                row |= 1 << in_bit
        rows.append((row, (rhs >> out_bit) & 1))
    x = _gf2_solve(rows, 32)
    if x is None:
        return None
    p = bytearray(4)
    for bit in range(32):
        if (x >> bit) & 1:
            p[bit // 8] |= 1 << (bit % 8)
    res = bytes(p)
    return res if crc32(data + res) == target else None


def _gf2_solve(rows: list[tuple[int, int]], nvars: int) -> Optional[int]:
    """Solve a GF(2) system; rows are (coeff_bitmask, rhs_bit). Returns packed x."""
    mat = [(a, b) for a, b in rows]
    pivot_for = {}
    for col in range(nvars):
        piv = next((i for i in range(len(mat)) if (mat[i][0] >> col) & 1 and i not in pivot_for.values()), None)
        if piv is None:
            continue
        pivot_for[col] = piv
        for i in range(len(mat)):
            if i != piv and (mat[i][0] >> col) & 1:
                mat[i] = (mat[i][0] ^ mat[piv][0], mat[i][1] ^ mat[piv][1])
    x = 0
    for col, piv in pivot_for.items():
        if mat[piv][1]:
            x |= 1 << col
    return x


def _targets_from_text(text: str) -> list[int]:
    """Pull candidate CRC32 target values out of challenge text."""
    vals: list[int] = []
    seen: set[int] = set()
    # 0x-prefixed, then bare 8-hex tokens, then decimals that fit in 32 bits.
    for m in re.finditer(r"0x([0-9a-fA-F]{1,8})\b", text):
        v = int(m.group(1), 16)
        if v not in seen:
            seen.add(v); vals.append(v)
    for m in re.finditer(r"\b([0-9a-fA-F]{8})\b", text):
        v = int(m.group(1), 16)
        if v not in seen:
            seen.add(v); vals.append(v)
    for m in re.finditer(r"\b(\d{4,10})\b", text):
        v = int(m.group(1))
        if v <= 0xFFFFFFFF and v not in seen:
            seen.add(v); vals.append(v)
    return vals


def match_crc(ctx: "SolverContext") -> bool:
    text = (getattr(ctx, "combined_text", "") or getattr(ctx, "target", "") or "").lower()
    if "crc32" in text or "crc-32" in text:
        return True
    return ("crc" in text) and bool(re.search(r"0x[0-9a-fA-F]{1,8}|\b[0-9a-fA-F]{8}\b", text))


def _solve_impl(text: str, flag_format: str = "") -> dict[str, Any]:
    flags: list[dict[str, Any]] = []
    notes: list[str] = []
    targets = _targets_from_text(text)
    if not targets:
        return {"step": "crc32", "flags": [], "summary": "no CRC32 targets found", "output": ""}

    notes.append(f"Found {len(targets)} candidate CRC32 target(s).")

    # Multi-chunk: a run of CRC values is a flag split into blocks — brute each.
    if len(targets) >= 2:
        chunks: list[str] = []
        ok = True
        for t in targets:
            pre = crc32_brute(t)
            if pre is None:
                ok = False
                break
            chunks.append(pre)
        if ok and chunks:
            joined = "".join(chunks)
            notes.append(f"Recovered all {len(chunks)} chunk(s): {chunks}")
            cand = joined
            if flag_format:
                m = re.search(flag_format, joined)
                if m:
                    cand = m.group(0)
            flags.append({"flag": cand, "confidence": 92, "source": "crc32-multichunk"})

    # Single target: brute a short preimage.
    if not flags and len(targets) == 1:
        pre = crc32_brute(targets[0])
        if pre is not None:
            notes.append(f"CRC32 {targets[0]:#010x} -> preimage {pre!r}")
            flags.append({"flag": pre, "confidence": 80, "source": "crc32-preimage"})

    summary = (f"recovered {len(flags)} candidate(s) from {len(targets)} CRC32 target(s)"
               if flags else f"brute-forced {len(targets)} CRC32 target(s), no short preimage in budget")
    return {"step": "crc32", "flags": flags, "summary": summary, "output": "\n".join(notes)}


def _read_input(target: str) -> str:
    if target and os.path.isfile(target):
        try:
            with open(target, "rb") as fh:
                return fh.read(1_000_000).decode("latin-1", "replace")
        except OSError:
            return ""
    return target or ""


if register_solver is not None:
    @register_solver(
        name="crc32_solver",
        category="crypto",
        priority=72,
        match_fn=match_crc,
        description="CRC32 preimage brute-force, multi-chunk flag recovery, exact match, and byte-forging",
    )
    def solve(target: str, workdir: str = "") -> dict[str, Any]:
        """Recover flags from CRC32 checksums (single preimage or multi-chunk split)."""
        return _solve_impl(_read_input(target), os.environ.get("CTF_FLAG_FORMAT", ""))


def main() -> int:
    if len(sys.argv) < 2:
        print("USAGE: crc_solve.py <file-or-text>")
        return 2
    res = _solve_impl(_read_input(sys.argv[1]))
    print(res["summary"])
    for f in res["flags"]:
        print("FLAG:", f["flag"])
    return 0 if res["flags"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
