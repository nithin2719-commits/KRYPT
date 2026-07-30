"""GPU-accelerated cracking — uses the RTX GPU via hashcat, plus john for files.

The agent calls this with a ```crack block (a hash, or a path to a locked
zip/rar/pdf). Hashes go to hashcat on the GPU (CUDA); archive/file passwords go
through *2john -> john. rockyou is the default wordlist. Bounded by a timeout so
a slow mode can't hang the solve.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

ROCKYOU = next((p for p in ("/usr/share/wordlists/rockyou.txt",
                            os.path.expanduser("~/wordlists/rockyou.txt"))
                if os.path.exists(p)), "/usr/share/wordlists/rockyou.txt")
RULES = next((p for p in ("/usr/share/hashcat/rules/best64.rule",
                          "/usr/share/doc/hashcat/rules/best64.rule")
             if os.path.exists(p)), None)

# hash mode detection: (regex, hashcat -m, label). 32-hex is ambiguous md5/NTLM.
_MODES = [
    (r"^\$2[aby]\$", 3200, "bcrypt"),
    (r"^\$6\$", 1800, "sha512crypt"),
    (r"^\$5\$", 7400, "sha256crypt"),
    (r"^\$1\$", 500, "md5crypt"),
    (r"^\$apr1\$", 1600, "apache-md5"),
    (r"^[0-9a-fA-F]{32}$", 0, "md5"),
    (r"^[0-9a-fA-F]{40}$", 100, "sha1"),
    (r"^[0-9a-fA-F]{64}$", 1400, "sha256"),
    (r"^[0-9a-fA-F]{128}$", 1700, "sha512"),
]


def detect_modes(h: str) -> list[tuple[int, str]]:
    h = h.strip()
    out = []
    for rx, mode, label in _MODES:
        if re.match(rx, h):
            out.append((mode, label))
    if re.match(r"^[0-9a-fA-F]{32}$", h):
        out.append((1000, "ntlm"))  # also try NTLM for 32-hex
    return out


def crack_hash(h: str, wordlist: str = ROCKYOU, timeout: int = 180) -> str:
    """GPU hashcat crack. Returns the plaintext or a status string."""
    h = h.strip()
    modes = detect_modes(h)
    if not modes:
        return f"[crack: unrecognised hash format: {h[:40]}]"
    if not os.path.exists(wordlist):
        return f"[crack: wordlist not found: {wordlist}]"
    hf = tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False)
    hf.write(h + "\n")
    hf.close()
    try:
        for mode, label in modes:
            cmd = ["hashcat", "-m", str(mode), "-a", "0", "-O", "-w", "3",
                   "--potfile-disable", "--quiet", hf.name, wordlist]
            if RULES:
                cmd += ["-r", RULES]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                continue
            show = subprocess.run(["hashcat", "-m", str(mode), "--show",
                                   "--potfile-disable", hf.name, wordlist],
                                  capture_output=True, text=True, timeout=30)
            # with potfile disabled, re-show won't have it; parse the crack run instead
            run = subprocess.run(["hashcat", "-m", str(mode), "-a", "0", "-O", "-w", "3",
                                  "--show", hf.name], capture_output=True, text=True, timeout=20)
            for line in (run.stdout + "\n" + show.stdout).splitlines():
                if ":" in line and line.split(":", 1)[0].strip() == h:
                    return f"{label}: {line.split(':', 1)[1]}"
        # fall back: let hashcat keep its potfile so --show works
        for mode, label in modes:
            cmd = ["hashcat", "-m", str(mode), "-a", "0", "-O", "-w", "3",
                   "--quiet", hf.name, wordlist]
            if RULES:
                cmd += ["-r", RULES]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                continue
            run = subprocess.run(["hashcat", "-m", str(mode), "--show", hf.name],
                                 capture_output=True, text=True, timeout=20)
            for line in run.stdout.splitlines():
                if ":" in line:
                    return f"{label}: {line.split(':', 1)[1]}"
        return "[crack: not found in rockyou for any detected mode]"
    finally:
        try:
            os.unlink(hf.name)
        except OSError:
            pass


_2JOHN = {".zip": "zip2john", ".rar": "rar2john", ".7z": "7z2john",
          ".pdf": "pdf2john", ".gpg": "gpg2john", ".kdbx": "keepass2john"}


def crack_file(path: str, wordlist: str = ROCKYOU, timeout: int = 240) -> str:
    """Crack a password-protected archive/file via *2john -> john."""
    p = Path(path)
    if not p.exists():
        return f"[crack: no such file {path}]"
    tool = _2JOHN.get(p.suffix.lower())
    if not tool:
        return f"[crack: no john extractor for {p.suffix}]"
    try:
        ext = subprocess.run([tool, str(p)], capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return f"[crack: {tool} not installed]"
    except subprocess.TimeoutExpired:
        return "[crack: extractor timed out]"
    h = ext.stdout.strip()
    if not h:
        return f"[crack: {tool} produced no hash]"
    hf = tempfile.NamedTemporaryFile("w", suffix=".john", delete=False)
    hf.write(h + "\n")
    hf.close()
    try:
        subprocess.run(["john", f"--wordlist={wordlist}", hf.name],
                       capture_output=True, text=True, timeout=timeout)
        show = subprocess.run(["john", "--show", hf.name], capture_output=True, text=True, timeout=30)
        m = re.search(r":(.+?):", show.stdout) or re.search(r"\S+:(\S+)", show.stdout)
        if m:
            return f"password: {m.group(1)}"
        if "0 password hashes cracked" in show.stdout:
            return "[crack: password not in rockyou]"
        return show.stdout.strip()[:300] or "[crack: no result]"
    finally:
        try:
            os.unlink(hf.name)
        except OSError:
            pass


def crack(target: str, timeout: int = 180) -> str:
    """Route a crack request: a path -> file crack, else a hash crack."""
    t = target.strip().strip("'\"")
    if os.path.exists(os.path.expanduser(t)):
        return crack_file(os.path.expanduser(t), timeout=timeout)
    return crack_hash(t, timeout=timeout)
