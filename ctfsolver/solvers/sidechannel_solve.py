"""Side-channel timing and GDB instruction counting solver for difficult crackmes."""
from __future__ import annotations

import os
import shutil
import string
import subprocess
import time
from typing import Any

from ..flags import scan_text


DEFAULT_CHARSET = string.ascii_lowercase + string.digits + string.ascii_uppercase + "{}_-!?"


def count_gdb_instructions(binary_path: str, candidate_input: str, timeout: float = 3.0) -> int:
    """Run candidate input in GDB and count instructions executed before exit."""
    gdb_bin = shutil.which("gdb") or "/usr/bin/gdb"
    if not os.path.exists(gdb_bin):
        return 0

    import tempfile
    try:
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write(candidate_input)
            stdin_path = tf.name
        try:
            p = subprocess.Popen(
                [gdb_bin, "-batch", "-ex", "set pagination off", "-ex", f"run < {stdin_path}", binary_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            stdout, _ = p.communicate(timeout=timeout)
            return len(stdout.splitlines())
        finally:
            if os.path.exists(stdin_path):
                os.remove(stdin_path)
    except Exception:
        return 0


def _default_prefix() -> str:
    fmt = (os.environ.get("CTF_FLAG_FORMAT") or "").strip()
    if fmt:
        import re
        m = re.match(r"([A-Za-z0-9_]{1,24})\\?\{", fmt)
        if m:
            return m.group(1) + "{"
    return "flag{"


def solve_character_by_character(
    binary_path: str,
    known_prefix: str = "flag{",
    max_len: int = 32,
    charset: str = DEFAULT_CHARSET,
    mode: str = "timing",
    budget_s: float = 12.0,
) -> dict[str, Any]:
    """Recover flag character-by-character by measuring timing differentials or instruction steps."""
    current_flag = known_prefix
    recovered = False
    attempts_log: list[str] = []
    deadline = time.time() + max(1.0, budget_s)

    for pos in range(len(known_prefix), max_len):
        if time.time() >= deadline:
            break
        best_char = ""
        best_metric = -1.0

        for ch in charset:
            if time.time() >= deadline:
                break
            test_candidate = current_flag + ch
            padded = test_candidate.ljust(max_len, "A")

            t0 = time.perf_counter_ns()
            try:
                p = subprocess.run(
                    [binary_path],
                    input=padded.encode("utf-8"),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=0.5,
                )
                t1 = time.perf_counter_ns()
                elapsed = float(t1 - t0)

                out_txt = (p.stdout or b"").decode("latin-1", "replace")
                if "correct" in out_txt.lower() or "win" in out_txt.lower() or "success" in out_txt.lower():
                    flags = scan_text(out_txt)
                    if flags:
                        return {"solved": True, "flag": flags[0]["flag"], "flags": flags, "output": f"Found via prompt response: {flags[0]['flag']}"}

                if elapsed > best_metric:
                    best_metric = elapsed
                    best_char = ch

            except subprocess.TimeoutExpired:
                best_char = ch
                break
            except Exception:
                continue

        if best_char:
            current_flag += best_char
            attempts_log.append(f"Pos {pos}: recovered '{best_char}' (metric={best_metric:.2f}) -> {current_flag}")
            if best_char == "}":
                recovered = True
                break
        else:
            break

    flags = scan_text(current_flag) if recovered else []
    return {
        "solved": recovered,
        "flag": current_flag if recovered else "",
        "flags": flags,
        "output": "\n".join(attempts_log),
    }


def solve(binary_path: str, workdir: str = "") -> dict[str, Any]:
    """Execute side-channel analysis on target ELF binary within a strict time budget."""
    if not os.path.isfile(binary_path) or not os.access(binary_path, os.X_OK):
        return {"step": "sidechannel-crackme", "summary": "Not an executable binary", "output": "", "flags": []}
    try:
        with open(binary_path, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                return {"step": "sidechannel-crackme", "summary": "Not an ELF binary", "output": "", "flags": []}
    except OSError:
        return {"step": "sidechannel-crackme", "summary": "Unreadable binary", "output": "", "flags": []}

    res = solve_character_by_character(binary_path, known_prefix=_default_prefix(), max_len=24, budget_s=8.0)
    return {
        "step": "sidechannel-crackme",
        "summary": f"Side-channel timing analysis ({res.get('flag') or 'no match'})",
        "output": res.get("output", ""),
        "flags": res.get("flags", []),
    }
