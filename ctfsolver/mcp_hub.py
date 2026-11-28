"""KRYPT MCP Ecosystem Hub — discovery, permissions, health checks, and live client calls.

Provides a unified, permission-gated interface to Model Context Protocol (MCP)
servers using the official `mcp` Python SDK (`ClientSession`, `stdio_client`).
Includes curated defaults for actively maintained security, reverse engineering,
web automation, static analysis, and reasoning MCP servers, plus user config
overrides at `~/.config/krypt/mcp.json`.
"""
from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import re
import shutil
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.join(ROOT, "workspace")
CFG_PATH = os.path.expanduser("~/.config/krypt/mcp.json")

PERMISSION_LEVELS = {"read_only": 1, "analysis": 2, "active": 3}

# Tools that execute arbitrary commands, modify targets, or run active exploitation.
# Blocked unless `allow_active=True` or the server's policy explicitly permits active tools.
ACTIVE_DANGEROUS_PATTERNS = (
    "execute_command",
    "metasploit_*",
    "msfvenom_*",
    "hydra_*",
    "pacu_*",
    "sqlmap_*",
    "delete_file",
    "create_file",
    "modify_file",
    "install_python_package",
    "responder_*",
    "netexec_*",
)


@dataclass
class MCPServerSpec:
    name: str
    description: str
    command: str
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    categories: list[str] = field(default_factory=lambda: ["all"])
    permission_tier: str = "read_only"  # read_only | analysis | active
    enabled: bool = True
    health_url: str = ""
    required_env: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=lambda: ["*"])
    denied_tools: list[str] = field(default_factory=list)
    timeout: int = 45
    source_repo: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "command": self.command,
            "args": list(self.args),
            "env": dict(self.env),
            "categories": list(self.categories),
            "permission_tier": self.permission_tier,
            "enabled": self.enabled,
            "health_url": self.health_url,
            "required_env": list(self.required_env),
            "allowed_tools": list(self.allowed_tools),
            "denied_tools": list(self.denied_tools),
            "timeout": self.timeout,
            "source_repo": self.source_repo,
        }


def _default_catalog() -> dict[str, MCPServerSpec]:
    """Curated, actively maintained MCP servers relevant to CTF & security automation."""
    hex_venv_py = os.path.expanduser("~/tools/hexstrike-ai/hexstrike-env/bin/python3")
    hex_mcp = os.path.expanduser("~/tools/hexstrike-ai/hexstrike_mcp.py")
    ghidra_bin = shutil.which("pyghidra-mcp") or os.path.expanduser("~/tools/ghidra-mcp-env/bin/pyghidra-mcp")

    return {
        "hexstrike-ai": MCPServerSpec(
            name="hexstrike-ai",
            description="150+ offensive/defensive security & CTF tools (Nmap, Nuclei, Binwalk, Volatility, etc.)",
            command=hex_venv_py if os.path.exists(hex_venv_py) else "python3",
            args=[hex_mcp, "--server", os.environ.get("HEXSTRIKE_URL", "http://127.0.0.1:8889")],
            categories=["web", "pwn", "rev", "forensics", "crypto", "osint", "network"],
            permission_tier="analysis",
            enabled=os.path.exists(hex_mcp),
            health_url=os.environ.get("HEXSTRIKE_HEALTH", "http://127.0.0.1:8889/health"),
            allowed_tools=["*"],
            denied_tools=list(ACTIVE_DANGEROUS_PATTERNS),
            timeout=60,
            source_repo="hexstrike-ai (local)",
        ),
        "alterpwn": MCPServerSpec(
            name="alterpwn",
            description="AIO CTF MCP — 11 tools for math-heavy crypto, pwn, forensics, reference search, guesser, and sandboxed shell (Dockerized)",
            command="docker",
            args=["run", "--rm", "-i", "--network=host", "alterpwn"],
            categories=["crypto", "pwn", "forensics", "misc"],
            permission_tier="analysis",
            enabled=bool(shutil.which("docker")),
            allowed_tools=["*"],
            timeout=90,
            source_repo="paperalt/AlterPwn",
        ),
        "ghidra": MCPServerSpec(
            name="ghidra",
            description="Ghidra headless binary import, decompilation, xrefs, and symbol inspection",
            command=ghidra_bin,
            args=["-t", "stdio"],
            env={"GHIDRA_INSTALL_DIR": os.environ.get("GHIDRA_INSTALL_DIR", "/opt/ghidra")},
            categories=["rev", "pwn", "binary"],
            permission_tier="read_only",
            enabled=bool(shutil.which(ghidra_bin) or os.path.exists(ghidra_bin)),
            allowed_tools=["*"],
            timeout=90,
            source_repo="LaurieWired/pyghidra-mcp",
        ),
        "radare2": MCPServerSpec(
            name="radare2",
            description="Official radare2 MCP server for fast disassembly, strings, and ESIL inspection",
            command=shutil.which("r2mcp") or (
                os.path.expanduser("~/.local/share/radare2/prefix/bin/r2mcp")
                if os.path.exists(os.path.expanduser("~/.local/share/radare2/prefix/bin/r2mcp"))
                else "r2mcp"
            ),
            args=[],
            categories=["rev", "pwn", "binary"],
            permission_tier="read_only",
            enabled=bool(
                shutil.which("r2mcp")
                or os.path.exists(os.path.expanduser("~/.local/share/radare2/prefix/bin/r2mcp"))
            ),
            allowed_tools=["*"],
            timeout=45,
            source_repo="radareorg/radare2-mcp",
        ),
        "semgrep": MCPServerSpec(
            name="semgrep",
            description="Static code security analysis & secret/vulnerability pattern scanning",
            command="uvx",
            args=["semgrep-mcp"],
            categories=["web", "rev", "crypto", "misc"],
            permission_tier="read_only",
            enabled=bool(shutil.which("uvx") and shutil.which("semgrep")),
            allowed_tools=["*"],
            timeout=60,
            source_repo="semgrep/mcp",
        ),
        "playwright": MCPServerSpec(
            name="playwright",
            description="Official Microsoft Playwright browser automation for JS-heavy/SPA web challenges",
            command="npx",
            args=["-y", "@playwright/mcp@latest"],
            categories=["web"],
            permission_tier="analysis",
            enabled=bool(shutil.which("npx")),
            allowed_tools=["*"],
            timeout=60,
            source_repo="microsoft/playwright-mcp",
        ),
        "fetch": MCPServerSpec(
            name="fetch",
            description="Official MCP reference web content fetcher & HTML-to-Markdown converter",
            command="uvx",
            args=["mcp-server-fetch"],
            categories=["web", "osint"],
            permission_tier="read_only",
            enabled=bool(shutil.which("uvx")),
            allowed_tools=["fetch"],
            timeout=30,
            source_repo="modelcontextprotocol/servers",
        ),
        "filesystem": MCPServerSpec(
            name="filesystem",
            description="Official MCP reference scoped filesystem access restricted to KRYPT workspace",
            command="npx",
            args=["-y", "@modelcontextprotocol/server-filesystem", WORKSPACE],
            categories=["all"],
            permission_tier="read_only",
            enabled=bool(shutil.which("npx")),
            allowed_tools=["read_*", "list_*", "search_*", "get_file_info", "directory_tree"],
            denied_tools=["write_file", "edit_file", "move_file", "create_directory"],
            timeout=30,
            source_repo="modelcontextprotocol/servers",
        ),
        "sequential-thinking": MCPServerSpec(
            name="sequential-thinking",
            description="Official MCP structured step-by-step reasoning and hypothesis revision server",
            command="npx",
            args=["-y", "@modelcontextprotocol/server-sequential-thinking"],
            categories=["all"],
            permission_tier="read_only",
            enabled=bool(shutil.which("npx")),
            allowed_tools=["*"],
            timeout=30,
            source_repo="modelcontextprotocol/servers",
        ),
        "memory": MCPServerSpec(
            name="memory",
            description="Official MCP persistent knowledge-graph memory for cross-challenge entities & clues",
            command="npx",
            args=["-y", "@modelcontextprotocol/server-memory"],
            env={"MEMORY_FILE_PATH": os.path.join(WORKSPACE, "mcp_memory.jsonl")},
            categories=["all"],
            permission_tier="analysis",
            enabled=bool(shutil.which("npx")),
            allowed_tools=["*"],
            timeout=30,
            source_repo="modelcontextprotocol/servers",
        ),
        "github": MCPServerSpec(
            name="github",
            description="GitHub API MCP server for OSINT, leaked commits, and repo security audits",
            command="npx",
            args=["-y", "@modelcontextprotocol/server-github"],
            env={"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_PERSONAL_ACCESS_TOKEN}"},
            categories=["osint", "web"],
            permission_tier="read_only",
            enabled=bool(shutil.which("npx") and os.environ.get("GITHUB_PERSONAL_ACCESS_TOKEN")),
            required_env=["GITHUB_PERSONAL_ACCESS_TOKEN"],
            allowed_tools=["*"],
            timeout=30,
            source_repo="modelcontextprotocol/servers",
        ),
    }


def _expand_env(env_map: dict[str, str]) -> dict[str, str]:
    """Expand `${VAR}` references from os.environ without leaking unset placeholders."""
    out: dict[str, str] = {}
    for k, v in (env_map or {}).items():
        if not isinstance(v, str):
            continue
        def _repl(m: re.Match[str]) -> str:
            return os.environ.get(m.group(1), "")
        expanded = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", _repl, v)
        if expanded:
            out[k] = expanded
    return out


def _http_ok(url: str, timeout: float = 0.8) -> bool:
    if not url:
        return True
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status < 500
    except Exception:
        return False


def _command_available(cmd: str) -> bool:
    if not cmd:
        return False
    if os.path.isabs(cmd):
        return os.path.exists(cmd) and os.access(cmd, os.X_OK)
    return shutil.which(cmd) is not None


class MCPHub:
    """Manages MCP server configurations, health checks, permissions, and SDK calls."""

    def __init__(self, cfg_path: str = CFG_PATH):
        self.cfg_path = cfg_path
        self._tool_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._servers: dict[str, MCPServerSpec] = {}
        self.reload()

    def reload(self) -> None:
        servers = _default_catalog()
        user_cfg: dict[str, Any] = {}
        try:
            if os.path.exists(self.cfg_path):
                with open(self.cfg_path, "r", encoding="utf-8") as fh:
                    user_cfg = json.load(fh)
        except Exception:
            user_cfg = {}

        overrides = user_cfg.get("servers") or {}
        if isinstance(overrides, dict):
            for name, raw in overrides.items():
                if not isinstance(raw, dict):
                    continue
                if name in servers:
                    base = servers[name]
                    for field_name in (
                        "description", "command", "args", "env", "categories",
                        "permission_tier", "enabled", "health_url", "required_env",
                        "allowed_tools", "denied_tools", "timeout", "source_repo",
                    ):
                        if field_name in raw:
                            setattr(base, field_name, raw[field_name])
                else:
                    servers[name] = MCPServerSpec(
                        name=name,
                        description=raw.get("description", "Custom MCP server"),
                        command=raw.get("command", ""),
                        args=list(raw.get("args") or []),
                        env=dict(raw.get("env") or {}),
                        categories=list(raw.get("categories") or ["all"]),
                        permission_tier=raw.get("permission_tier", "read_only"),
                        enabled=bool(raw.get("enabled", True)),
                        health_url=raw.get("health_url", ""),
                        required_env=list(raw.get("required_env") or []),
                        allowed_tools=list(raw.get("allowed_tools") or ["*"]),
                        denied_tools=list(raw.get("denied_tools") or []),
                        timeout=int(raw.get("timeout", 45)),
                        source_repo=raw.get("source_repo", "custom"),
                    )
        self._servers = servers

    def save_config(self) -> None:
        os.makedirs(os.path.dirname(self.cfg_path), exist_ok=True)
        data = {
            "version": 1,
            "servers": {name: spec.to_dict() for name, spec in self._servers.items()},
        }
        tmp = self.cfg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, self.cfg_path)
        try:
            os.chmod(self.cfg_path, 0o600)
        except OSError:
            pass

    def get_server(self, name: str) -> MCPServerSpec | None:
        return self._servers.get(name)

    def sdk_available(self) -> bool:
        import importlib.util
        return importlib.util.find_spec("mcp") is not None

    def server_status(self, name: str, check_health: bool = True) -> dict[str, Any]:
        spec = self._servers.get(name)
        if not spec:
            return {"name": name, "exists": False, "ready": False, "reason": "unknown server"}
        cmd_ok = _command_available(spec.command)
        env_merged = {**os.environ, **_expand_env(spec.env)}
        missing_env = [k for k in spec.required_env if not env_merged.get(k)]
        health_ok = _http_ok(spec.health_url) if (check_health and spec.health_url) else True
        ready = bool(spec.enabled and cmd_ok and not missing_env and health_ok)
        reason = "ready"
        if not spec.enabled:
            reason = "disabled"
        elif not cmd_ok:
            reason = f"command missing: {spec.command}"
        elif missing_env:
            reason = f"missing env: {', '.join(missing_env)}"
        elif not health_ok:
            reason = f"service unreachable: {spec.health_url}"
        return {
            "name": spec.name,
            "exists": True,
            "enabled": spec.enabled,
            "command_ok": cmd_ok,
            "missing_env": missing_env,
            "health_ok": health_ok,
            "ready": ready,
            "reason": reason,
            "permission_tier": spec.permission_tier,
            "categories": spec.categories,
            "description": spec.description,
            "source_repo": spec.source_repo,
        }

    def list_servers(self, check_health: bool = True) -> list[dict[str, Any]]:
        return [self.server_status(name, check_health=check_health) for name in sorted(self._servers)]

    def servers_for_category(self, category: str, check_health: bool = True) -> list[dict[str, Any]]:
        cat = (category or "auto").lower()
        out = []
        for st in self.list_servers(check_health=check_health):
            if not st["ready"]:
                continue
            cats = [c.lower() for c in st["categories"]]
            if cat in ("auto", "all") or "all" in cats or cat in cats:
                out.append(st)
        return out

    def is_tool_permitted(
        self,
        server_name: str,
        tool_name: str,
        max_permission: str = "analysis",
        allow_active: bool = False,
    ) -> tuple[bool, str]:
        spec = self._servers.get(server_name)
        if not spec:
            return False, f"Unknown MCP server '{server_name}'"
        if not spec.enabled:
            return False, f"MCP server '{server_name}' is disabled"

        eff_max = "active" if allow_active else max_permission
        srv_lvl = PERMISSION_LEVELS.get(spec.permission_tier, 2)
        max_lvl = PERMISSION_LEVELS.get(eff_max, 2)
        if srv_lvl > max_lvl:
            return False, f"Server '{server_name}' tier '{spec.permission_tier}' exceeds '{eff_max}'"

        if not allow_active:
            for pat in spec.denied_tools:
                if fnmatch.fnmatch(tool_name, pat):
                    return False, f"Tool '{tool_name}' blocked by server policy ('{pat}')"

        if spec.allowed_tools:
            if not any(fnmatch.fnmatch(tool_name, pat) for pat in spec.allowed_tools):
                return False, f"Tool '{tool_name}' not in server allowlist"

        return True, "allowed"

    def _build_stdio_params(self, spec: MCPServerSpec):
        from mcp import StdioServerParameters
        merged_env = dict(os.environ)
        merged_env.update(_expand_env(spec.env))
        return StdioServerParameters(command=spec.command, args=list(spec.args), env=merged_env)

    async def _alist_tools(self, server_name: str, timeout: float) -> list[dict[str, Any]]:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client

        spec = self._servers[server_name]
        params = self._build_stdio_params(spec)

        async def _run():
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    res = await session.list_tools()
                    return [
                        {
                            "name": t.name,
                            "description": (t.description or "").strip(),
                            "inputSchema": getattr(t, "inputSchema", {}) or {},
                        }
                        for t in (res.tools or [])
                    ]

        return await asyncio.wait_for(_run(), timeout=timeout)

    def list_tools(self, server_name: str, timeout: float = 20.0, use_cache: bool = True) -> dict[str, Any]:
        st = self.server_status(server_name, check_health=True)
        if not st["ready"]:
            return {"ok": False, "server": server_name, "tools": [], "error": st["reason"]}
        if not self.sdk_available():
            return {"ok": False, "server": server_name, "tools": [], "error": "mcp Python SDK not installed"}

        now = time.time()
        if use_cache and server_name in self._tool_cache:
            ts, cached = self._tool_cache[server_name]
            if now - ts < 120.0:
                return {"ok": True, "server": server_name, "tools": cached, "cached": True}

        try:
            tools = asyncio.run(self._alist_tools(server_name, timeout))
            self._tool_cache[server_name] = (now, tools)
            return {"ok": True, "server": server_name, "tools": tools, "cached": False}
        except Exception as e:
            return {"ok": False, "server": server_name, "tools": [], "error": f"{type(e).__name__}: {e}"}

    async def _acall_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        timeout: float,
    ) -> dict[str, Any]:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client

        spec = self._servers[server_name]
        params = self._build_stdio_params(spec)

        async def _run():
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    res = await session.call_tool(tool_name, arguments or {})
                    chunks = []
                    for item in (getattr(res, "content", None) or []):
                        txt = getattr(item, "text", None)
                        if txt is not None:
                            chunks.append(txt)
                        else:
                            chunks.append(str(item))
                    return {
                        "is_error": bool(getattr(res, "isError", False)),
                        "text": "\n".join(chunks),
                    }

        return await asyncio.wait_for(_run(), timeout=timeout)

    def call_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        max_permission: str = "analysis",
        allow_active: bool = False,
        retries: int = 1,
    ) -> dict[str, Any]:
        """Safely invoke an MCP tool with permission enforcement and transient retry recovery."""
        t0 = time.time()
        ok_perm, perm_reason = self.is_tool_permitted(
            server_name, tool_name, max_permission=max_permission, allow_active=allow_active
        )
        if not ok_perm:
            return {
                "ok": False,
                "server": server_name,
                "tool": tool_name,
                "content": "",
                "error": f"Permission denied: {perm_reason}",
                "duration_s": round(time.time() - t0, 3),
            }

        st = self.server_status(server_name, check_health=True)
        if not st["ready"]:
            return {
                "ok": False,
                "server": server_name,
                "tool": tool_name,
                "content": "",
                "error": st["reason"],
                "duration_s": round(time.time() - t0, 3),
            }
        if not self.sdk_available():
            return {
                "ok": False,
                "server": server_name,
                "tool": tool_name,
                "content": "",
                "error": "mcp Python SDK not installed",
                "duration_s": round(time.time() - t0, 3),
            }

        spec = self._servers[server_name]
        eff_timeout = float(timeout or spec.timeout or 45)
        last_err = ""
        for attempt in range(max(1, retries + 1)):
            try:
                res = asyncio.run(self._acall_tool(server_name, tool_name, arguments or {}, eff_timeout))
                is_err = bool(res.get("is_error"))
                return {
                    "ok": not is_err,
                    "server": server_name,
                    "tool": tool_name,
                    "content": res.get("text", ""),
                    "error": res.get("text", "") if is_err else "",
                    "duration_s": round(time.time() - t0, 3),
                }
            except Exception as e:
                last_err = self._format_exc(e)
                if attempt < retries:
                    time.sleep(0.4 * (attempt + 1))

        return {
            "ok": False,
            "server": server_name,
            "tool": tool_name,
            "content": "",
            "error": last_err,
            "duration_s": round(time.time() - t0, 3),
        }

    def export_client_config(self, include_disabled: bool = False) -> dict[str, Any]:
        """Export standard mcpServers config compatible with Claude Code / Antigravity / Cursor."""
        servers_out: dict[str, Any] = {}
        for name, spec in sorted(self._servers.items()):
            st = self.server_status(name, check_health=False)
            if not include_disabled and not (spec.enabled and st["command_ok"]):
                continue
            entry: dict[str, Any] = {
                "type": "stdio",
                "command": spec.command,
                "args": list(spec.args),
            }
            expanded_env = _expand_env(spec.env)
            if expanded_env:
                entry["env"] = expanded_env
            servers_out[name] = entry

        # Also include KRYPT itself as an MCP server
        py_bin = os.path.expanduser("~/Tools/venv/bin/python3")
        if not os.path.exists(py_bin):
            py_bin = "python3"
        servers_out["krypt"] = {
            "type": "stdio",
            "command": py_bin,
            "args": ["-m", "ctfsolver", "mcp-server"],
            "env": {"PYTHONPATH": ROOT},
        }
        return {"mcpServers": servers_out}


_HUB_INSTANCE: MCPHub | None = None


def get_mcp_hub() -> MCPHub:
    global _HUB_INSTANCE
    if _HUB_INSTANCE is None:
        _HUB_INSTANCE = MCPHub()
    return _HUB_INSTANCE
