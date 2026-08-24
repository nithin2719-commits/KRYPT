"""Persistent memory — the four layers the autonomous-CTF research calls for, in one
small SQLite file (`~/.config/krypt/memory.db`). No heavy vector models (8 GB VRAM):
retrieval is **hybrid** = SQLite FTS5 keyword match + a pure-python token-overlap
rerank, which is honest and dependency-free.

Layers (Part 5 of the spec):
