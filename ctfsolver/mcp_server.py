"""KRYPT MCP Server — exposes KRYPT's triage, decoders, solvers, planner, and Vault via MCP.

Run via:
    python3 -m ctfsolver mcp-server
or:
    ./ctf mcp-server

Compatible with Claude Code, Antigravity (AGY), Cursor, and any stdio MCP client.
"""
from __future__ import annotations

import json
import os
from typing import Any


def build_mcp_server():
    """Construct and configure the FastMCP server instance with KRYPT tools."""
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("krypt")

    @mcp.tool()
    def krypt_magic_decode(text_or_hex: str, flag_format: str = "") -> str:
        """Run KRYPT's recursive BFS magic decoder (base64/32/58/62/85, hex, rot13/47, Caesar, Affine, Vigenere, Bacon, Braille, Morse, gzip/zlib, XOR)."""
        from .decoders import magic
        from .flags import scan_encoded, scan_text

        raw = (text_or_hex or "").encode("utf-8", "replace")
        old = os.environ.get("CTF_FLAG_FORMAT")
        try:
            if flag_format:
                os.environ["CTF_FLAG_FORMAT"] = flag_format
            direct = scan_text(text_or_hex, format_hint=flag_format)
            enc = scan_encoded(raw, format_hint=flag_format)
            res = magic(raw)
            return json.dumps({
                "found": bool(direct or enc or res.get("found")),
                "direct_flags": direct,
                "encoded_flags": enc,
                "magic": res,
            }, indent=2, default=str)
        finally:
            if flag_format:
                if old is not None:
                    os.environ["CTF_FLAG_FORMAT"] = old
                else:
                    os.environ.pop("CTF_FLAG_FORMAT", None)

    @mcp.tool()
    def krypt_triage(target: str, briefing: str = "", category: str = "auto", flag_format: str = "") -> str:
        """Run deterministic KRYPT triage (file, strings, exiftool, binwalk, category solvers, recursive carving) on a file, URL, host:port, or briefing."""
        from gui import server as gui_server

        res = gui_server.solve(
            target=target,
            description=briefing,
            use_ai=False,
            category=category,
            engine="triage",
            flag_format=flag_format,
        )
        return json.dumps({
            "target": res.get("target"),
            "flags": res.get("flags", []),
            "workdir": res.get("workdir", ""),
            "steps": [
                {"step": s.get("step"), "summary": s.get("summary"), "flags": s.get("flags", [])}
                for s in (res.get("steps") or [])
            ],
            "markdown": (res.get("markdown") or "")[:8000],
        }, indent=2, default=str)

    @mcp.tool()
    def krypt_plan(target: str = "", briefing: str = "", category: str = "auto", flag_format: str = "") -> str:
        """Profile a challenge and generate an intelligent multi-step execution plan with recommended solvers and MCP tools."""
        from .planner import build_plan

        plan = build_plan(target=target, briefing=briefing, category=category, flag_format=flag_format)
        return json.dumps(plan.to_dict(), indent=2, default=str)

    @mcp.tool()
    def krypt_solve_god(target: str = "", briefing: str = "", category: str = "auto", flag_format: str = "", timeout: int = 120) -> str:
        """Run KRYPT's apex multi-tier autonomous solver (Tier 1 magic + Tier 2 parallel plugin solvers + deterministic triage)."""
        from .god import GodSolver

        res = GodSolver(event="mcp", flag_format=flag_format, auto_submit=False).solve(
            target=target,
            briefing=briefing,
            category=category,
            flag_format=flag_format,
            timeout=timeout,
        )
        return json.dumps({
            "solved": res.get("solved", False),
            "flag": res.get("flag", ""),
            "flags": res.get("flags", []),
            "engine": res.get("engine", ""),
            "duration": res.get("duration", 0),
            "phases_run": res.get("phases_run", []),
            "findings": res.get("findings", []),
            "workdir": res.get("workdir", ""),
        }, indent=2, default=str)

    @mcp.tool()
    def krypt_rsa_attack(text_or_file: str) -> str:
        """Run pure-Python RSA cryptanalysis (small-e, Wiener, Fermat, Pollard p-1, common modulus, Hastad, FactorDB) on RSA params or PEM file."""
        from .solvers import rsa_attacks, sage_crypto

        content = text_or_file
        if os.path.isfile(text_or_file):
            with open(text_or_file, "r", errors="replace") as fh:
                content = fh.read(200000)
        res = rsa_attacks.solve(text_or_file, "")
        sage_res = sage_crypto.parse_and_attack(content)
        return json.dumps({"rsa_attacks": res, "sage_crypto": sage_res}, indent=2, default=str)

    @mcp.tool()
    def krypt_xor_analyze(text_or_file: str) -> str:
        """Run single-byte, repeating-key Kasiski/IoC, and known-plaintext XOR cryptanalysis on a file or ciphertext string."""
        from .solvers import xor_solver

        return json.dumps(xor_solver.solve(text_or_file, ""), indent=2, default=str)

    @mcp.tool()
    def krypt_web_fingerprint(url: str) -> str:
        """Passively fingerprint an HTTP(S) target's stack, WAF/CDN, Flask session cookies, HTML comments, and disclosed endpoints."""
        from .solvers import web_fingerprint

        return json.dumps(web_fingerprint.solve(url, ""), indent=2, default=str)

    @mcp.tool()
    def krypt_vault_search(query: str = "") -> str:
        """List or search solved challenges and flags stored in KRYPT's Vault."""
        from . import vault

        data = vault.list_events()
        q = (query or "").strip().lower()
        results: list[dict[str, Any]] = []
        for ev in data.get("events", []):
            for s in ev.get("solves", []):
                blob = f"{ev.get('name', '')} {s.get('target', '')} {s.get('flag', '')} {s.get('category', '')}".lower()
                if not q or q in blob:
                    results.append({"event": ev.get("name"), **s})
        return json.dumps({"count": len(results), "solves": results[:50]}, indent=2, default=str)

    @mcp.tool()
    def krypt_worker_status() -> str:
        """Get KRYPT Active CTF Worker status, queue length, solved count, and current task."""
        from .worker import get_worker

        w = get_worker()
        return json.dumps({"status": w.status(), "queue": w.get_queue()[:30]}, indent=2, default=str)

    @mcp.tool()
    def krypt_worker_enqueue(target: str, name: str = "", category: str = "auto", briefing: str = "", points: int = 0) -> str:
        """Enqueue a new challenge target or briefing into KRYPT's Active CTF Worker queue."""
        from .worker import get_worker

        w = get_worker()
        t = w.enqueue(target=target, name=name, category=category, briefing=briefing, points=points)
        return json.dumps({"ok": True, "task": t.to_dict()}, indent=2, default=str)

    @mcp.tool()
    def krypt_mcp_status() -> str:
        """Inspect KRYPT's configured MCP server ecosystem, availability, and permission tiers."""
        from .mcp_hub import get_mcp_hub

        hub = get_mcp_hub()
        return json.dumps({"sdk_available": hub.sdk_available(), "servers": hub.list_servers(check_health=False)}, indent=2, default=str)

    return mcp


def main() -> int:
    try:
        mcp = build_mcp_server()
    except ImportError as e:
        print(f"MCP SDK unavailable: {e}. Install with: pip install mcp", flush=True)
        return 1
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
