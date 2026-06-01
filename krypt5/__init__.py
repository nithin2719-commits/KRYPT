"""KRYPT v5 — lean multi-brain CTF solver.

A small core, the opposite of the old 19k-line sprawl:
  - providers.py : one call path for every OpenAI-compatible brain + claude CLI
  - router.py    : owns the conversation, fails over between brains, keeps context
  - session.py   : conversation state + file/image attachments
  - tui.py       : Claude-Code-style terminal chat

The agentic solve loop (tools + MCP) and platform adapters build on top of this.
"""

__version__ = "5.0.0"
