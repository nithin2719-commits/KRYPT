"""KRYPT's own MCP client hub — MCP wired into KRYPT, independent of agy/claude.

Connects to the stdio MCP servers listed in ~/.config/krypt/mcp.json (seeded with
hexstrike + ghidra), keeps the sessions open on a background asyncio loop, and
exposes plain sync `list_tools()` / `call()` so the solve loop can invoke pwn,
rev, forensics and recon tools without any async plumbing leaking upward.
