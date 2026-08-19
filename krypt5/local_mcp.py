#!/usr/bin/env python3
"""KRYPT local-tools MCP server — a trusted, first-party second MCP.

Wraps CTF tools already installed on the box (strings, file, binwalk, exiftool,
steghide, zsteg, foremost, xxd) as MCP tools, so KRYPT does not depend on a single
MCP server. It's our own code (no untrusted repo), commands run with argument
lists (no shell), paths are validated, and every call is time-bounded.

Run as a stdio MCP server:  python3 local_mcp.py
"""
from __future__ import annotations

import os
import shutil
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("krypt-local")
MAX = 8000


def _path(p: str):
    p = os.path.expanduser((p or "").strip().strip("'\""))
    if not p or not os.path.exists(p):
        return None
    return p


def _run(cmd: list[str], timeout: int = 90) -> str:
    if not shutil.which(cmd[0]):
        return f"[{cmd[0]} not installed]"
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]"
    except Exception as e:
        return f"[error: {e}]"
    out = (r.stdout or "") + (("\n[stderr]\n" + r.stderr) if r.stderr.strip() else "")
    out = out.strip() or f"[exit {r.returncode}, no output]"
    return out[:MAX]


@mcp.tool()
def strings_scan(file_path: str, min_len: int = 4) -> str:
    """Printable strings in a file (like `strings -n <min_len>`)."""
    p = _path(file_path)
    return _run(["strings", "-n", str(max(1, min_len)), p]) if p else f"no such file: {file_path}"


@mcp.tool()
def file_type(file_path: str) -> str:
    """Identify a file's type (`file`)."""
    p = _path(file_path)
    return _run(["file", "-b", p]) if p else f"no such file: {file_path}"


@mcp.tool()
def hexdump(file_path: str, length: int = 512) -> str:
    """Hex + ASCII dump of the first <length> bytes (`xxd`)."""
    p = _path(file_path)
    return _run(["xxd", "-l", str(max(16, length)), p]) if p else f"no such file: {file_path}"


@mcp.tool()
def binwalk_scan(file_path: str) -> str:
    """Scan for embedded files/signatures (`binwalk`)."""
    p = _path(file_path)
    return _run(["binwalk", p]) if p else f"no such file: {file_path}"


@mcp.tool()
def exif(file_path: str) -> str:
    """Read metadata (`exiftool`) — useful for stego/forensics."""
    p = _path(file_path)
    return _run(["exiftool", p]) if p else f"no such file: {file_path}"


@mcp.tool()
def zsteg_scan(file_path: str) -> str:
    """LSB stego scan for PNG/BMP (`zsteg -a`)."""
    p = _path(file_path)
    return _run(["zsteg", "-a", p]) if p else f"no such file: {file_path}"


@mcp.tool()
def steghide_extract(file_path: str, passphrase: str = "") -> str:
    """Try to extract hidden data with steghide (empty passphrase by default)."""
    p = _path(file_path)
    if not p:
        return f"no such file: {file_path}"
    out = f"{p}.steghide_out"
    r = _run(["steghide", "extract", "-sf", p, "-p", passphrase, "-xf", out, "-f"])
    if os.path.exists(out):
        try:
            data = open(out, "rb").read()[:MAX]
            return f"extracted {len(data)} bytes to {out}:\n" + data.decode("utf-8", "replace")
        except Exception as e:
            return f"extracted to {out} ({e})"
    return r


@mcp.tool()
def carve(file_path: str) -> str:
    """Carve embedded files out (`binwalk -e`); returns the extraction summary."""
    p = _path(file_path)
    return _run(["binwalk", "-e", "--run-as=root", p], timeout=120) if p else f"no such file: {file_path}"


# --- file / forensics evidence tools (typed, validated, bounded) ------------
@mcp.tool()
def file_metadata(file_path: str) -> str:
    """Size, type, md5/sha1/sha256 and Shannon entropy (entropy ~8.0 ⇒ encrypted/
    compressed/packed). One call for the 'what is this file' question."""
    import hashlib
    import math
    p = _path(file_path)
    if not p:
        return f"no such file: {file_path}"
    data = open(p, "rb").read()
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for cnt in counts:
        if cnt:
            pr = cnt / len(data)
            ent -= pr * math.log2(pr)
    ft = _run(["file", "-b", p])
    return (f"path: {p}\nsize: {len(data)} bytes\ntype: {ft}\n"
            f"md5:    {hashlib.md5(data).hexdigest()}\n"
            f"sha1:   {hashlib.sha1(data).hexdigest()}\n"
            f"sha256: {hashlib.sha256(data).hexdigest()}\n"
            f"entropy: {ent:.3f} / 8.0"
            + ("  (high — likely encrypted/compressed)" if ent > 7.5 else ""))


@mcp.tool()
def http_analyze(file_path: str) -> str:
    """Parse a SAVED HTTP request or response (a .http/.txt dump): method/status,
    headers, cookies, and query/body parameters — web-evidence triage without a net."""
    p = _path(file_path)
    if not p:
        return f"no such file: {file_path}"
    raw = open(p, "r", errors="replace").read()[:20000]
    lines = raw.splitlines()
    if not lines:
        return "[empty]"
    out = [f"start-line: {lines[0]}"]
    headers, params = [], []
    from urllib.parse import urlparse, parse_qsl
    m = lines[0].split()
    if len(m) >= 2 and m[0].isupper():
        params += parse_qsl(urlparse(m[1]).query)
    body_i = None
    for i, ln in enumerate(lines[1:], 1):
        if ln == "":
            body_i = i + 1
            break
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    for k, v in headers:
        if k.lower() in ("cookie", "set-cookie", "authorization", "host",
                         "content-type", "user-agent", "location", "x-flag"):
            out.append(f"  {k}: {v[:200]}")
    if body_i and body_i < len(lines):
        body = "\n".join(lines[body_i:])[:1000]
        params += parse_qsl(body)
        if body.strip().startswith(("{", "[")):
            out.append(f"body(json): {body[:400]}")
    if params:
        out.append("params: " + ", ".join(f"{k}={v[:60]}" for k, v in params[:20]))
    return "\n".join(out)


@mcp.tool()
def pcap_summary(file_path: str) -> str:
    """Summarise a packet capture: protocol hierarchy + top conversations
    (`tshark`/`capinfos`), so the agent sees the shape before extracting streams."""
    p = _path(file_path)
    if not p:
        return f"no such file: {file_path}"
    if shutil.which("tshark"):
        hier = _run(["tshark", "-r", p, "-q", "-z", "io,phs"], timeout=60)
        convs = _run(["tshark", "-r", p, "-q", "-z", "conv,tcp"], timeout=60)
        return f"=== protocol hierarchy ===\n{hier}\n=== tcp conversations ===\n{convs[:3000]}"
    return _run(["capinfos", p]) if shutil.which("capinfos") else "[tshark/capinfos not installed]"


@mcp.tool()
def disasm_info(file_path: str) -> str:
    """Static binary metadata: ELF/PE header, sections, symbols and security
    mitigations (`file` + `readelf`/`rabin2`) — RE triage before full decompilation."""
    p = _path(file_path)
    if not p:
        return f"no such file: {file_path}"
    ft = _run(["file", "-b", p])
    if shutil.which("rabin2"):
        info = _run(["rabin2", "-I", p])
        syms = _run(["rabin2", "-qs", p])[:2000]
        return f"type: {ft}\n=== info ===\n{info}\n=== symbols ===\n{syms}"
    if shutil.which("readelf"):
        return f"type: {ft}\n" + _run(["readelf", "-hSsW", p])[:4000]
    return f"type: {ft}\n[rabin2/readelf not installed]"


@mcp.tool()
def timeline(dir_path: str) -> str:
    """Chronological file-modification timeline of a directory — the backbone of a
    forensics 'what happened when' question."""
    p = _path(dir_path)
    if not p or not os.path.isdir(p):
        return f"not a directory: {dir_path}"
    import datetime
    rows = []
    for root, _dirs, files in os.walk(p):
        for f in files:
            fp = os.path.join(root, f)
            try:
                st = os.stat(fp)
            except OSError:
                continue
            rows.append((st.st_mtime, os.path.relpath(fp, p), st.st_size))
    rows.sort()
    out = [f"{datetime.datetime.fromtimestamp(t):%Y-%m-%d %H:%M:%S}  {rel}  ({sz}b)"
           for t, rel, sz in rows[:200]]
    return "\n".join(out) or "[no files]"


@mcp.tool()
def knowledge_search(query: str) -> str:
    """Search KRYPT's own procedural + semantic memory for techniques that worked on
    similar challenges (the Knowledge-MCP of the spec, backed by memory.py)."""
    try:
        from krypt5.memory import Memory
    except Exception:
        try:
            from memory import Memory
        except Exception as e:
            return f"[memory unavailable: {e}]"
    try:
        hits = Memory().search(query)
        return "\n".join(f"• {h}" for h in hits) or "[no matching knowledge yet]"
    except Exception as e:
        return f"[knowledge search error: {e}]"


if __name__ == "__main__":
    mcp.run()
