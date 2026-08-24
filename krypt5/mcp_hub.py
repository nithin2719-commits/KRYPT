"""KRYPT's own MCP client hub — MCP wired into KRYPT, independent of agy/claude.

Connects to the stdio MCP servers listed in ~/.config/krypt/mcp.json (seeded with
hexstrike + ghidra), keeps the sessions open on a background asyncio loop, and
exposes plain sync `list_tools()` / `call()` so the solve loop can invoke pwn,
rev, forensics and recon tools without any async plumbing leaking upward.

MCP is additive: if the config is empty or a server won't connect, KRYPT solves
without it. A broken server (e.g. ghidra needing a loaded project) is skipped,
never fatal.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Optional

from .config import CONFIG_DIR

MCP_JSON = CONFIG_DIR / "mcp.json"

# Known servers on Nithin's box (same commands agy uses). Seeded on first run.
_DEFAULT_MCP = {
    "servers": {
        "hexstrike-ai": {
            "command": "/home/nithin/tools/hexstrike-ai/hexstrike-env/bin/python3",
            "args": ["/home/nithin/tools/hexstrike-ai/hexstrike_mcp.py",
                     "--server", "http://127.0.0.1:8889"],
            "enabled": True,
            "note": "pwn/rev/web/forensics/recon toolkit",
        },
        "krypt-local": {
            "command": "python3",
            "args": ["/home/nithin/ctf-solver/krypt5/local_mcp.py"],
            "enabled": True,
            "note": "first-party trusted local CTF tools",
        },
        "ghidra": {
            "command": "/home/nithin/tools/ghidra-mcp-env/bin/pyghidra-mcp",
            "args": ["-t", "stdio"],
            "enabled": False,
            "note": "reverse engineering (needs a loaded project; enable when used)",
        },
    }
}


def ensure_mcp_config() -> dict:
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        if not MCP_JSON.exists():
            MCP_JSON.write_text(json.dumps(_DEFAULT_MCP, indent=2))
        return json.loads(MCP_JSON.read_text())
    except Exception:
        return _DEFAULT_MCP


class MCPHub:
    """Persistent sync facade over async MCP stdio sessions."""

    def __init__(self, config: Optional[dict] = None, connect_timeout: float = 40.0):
        self.config = config or ensure_mcp_config()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._stack: Optional[AsyncExitStack] = None
        self.sessions: dict = {}          # server -> ClientSession
        self.tools: dict[str, list] = {}  # server -> [ {name, description, schema} ]
        self.errors: dict[str, str] = {}  # server -> why it didn't connect
        # MCP servers are chatty on stderr; send it to a log file, NOT the
        # terminal, or it corrupts the full-screen TUI.
        try:
            self._errlog = open(CONFIG_DIR / "mcp-server.log", "a")
        except Exception:
            self._errlog = open(os.devnull, "w")
        self._connect(connect_timeout)

    # -- internals ---------------------------------------------------------
    def _run(self, coro, timeout=None):
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=timeout)

    def _connect(self, timeout: float):
        try:
            self._run(self._connect_all(), timeout=timeout)
        except Exception as e:
            self.errors["_hub"] = f"connect failed: {e}"

    async def _connect_all(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        self._stack = AsyncExitStack()
        for name, spec in (self.config.get("servers") or {}).items():
            if not spec.get("enabled"):
                continue
            try:
                params = StdioServerParameters(
                    command=spec["command"], args=spec.get("args", []),
                    env={**os.environ, **(spec.get("env") or {})})
                read, write = await self._stack.enter_async_context(
                    stdio_client(params, errlog=self._errlog))
                session = await self._stack.enter_async_context(ClientSession(read, write))
                await asyncio.wait_for(session.initialize(), timeout=25)
                listed = await asyncio.wait_for(session.list_tools(), timeout=25)
                self.sessions[name] = session
                self.tools[name] = [
                    {"name": t.name, "description": (t.description or "")[:200],
                     "schema": getattr(t, "inputSchema", None)}
                    for t in listed.tools
                ]
            except Exception as e:
                self.errors[name] = str(e)[:200]

    # -- public sync API ---------------------------------------------------
    @property
    def active(self) -> bool:
        return bool(self.sessions)

    def tool_index(self) -> dict[str, list[str]]:
        return {s: [t["name"] for t in ts] for s, ts in self.tools.items()}

    def find(self, tool_name: str) -> Optional[str]:
        for server, ts in self.tools.items():
            if any(t["name"] == tool_name for t in ts):
                return server
        return None

    def schema_for(self, tool_name: str):
        """(server, inputSchema|None) for a tool, or (None, None). Powers the
        protocol-layer validation that rejects malformed calls before they run."""
        for server, ts in self.tools.items():
            for t in ts:
                if t["name"] == tool_name:
                    return server, t.get("schema")
        return None, None

    def suggest(self, tool_name: str, k: int = 6) -> list[str]:
        """Closest real tool names for a bad call (substring, then fuzzy)."""
        import difflib
        allnames = [t["name"] for ts in self.tools.values() for t in ts]
        low = (tool_name or "").lower()
        hits = [n for n in allnames if low and (low in n.lower() or n.lower() in low)]
        if len(hits) < k:
            hits += difflib.get_close_matches(tool_name, allnames, n=k, cutoff=0.5)
        seen, out = set(), []
        for n in hits:
            if n not in seen:
                seen.add(n); out.append(n)
        return out[:k]

    def call(self, tool: str, args: dict, server: Optional[str] = None,
             timeout: float = 180.0) -> str:
        server = server or self.find(tool)
        if not server or server not in self.sessions:
            return f"[mcp error: no server has tool '{tool}']"
        try:
            res = self._run(self.sessions[server].call_tool(tool, arguments=args or {}),
                            timeout=timeout)
        except Exception as e:
            return f"[mcp error calling {server}.{tool}: {e}]"
        out = []
        for block in getattr(res, "content", []) or []:
            txt = getattr(block, "text", None)
            if txt:
                out.append(txt)
            elif getattr(block, "type", "") == "image":
                out.append("[image result]")
        text = "\n".join(out).strip() or "[no output]"
        return text[:8000]

    def shutdown(self):
        try:
            if self._stack:
                self._run(self._stack.aclose(), timeout=10)
        except Exception:
            pass
        self._loop.call_soon_threadsafe(self._loop.stop)
