"""Persistent memory — the four layers the autonomous-CTF research calls for, in one
small SQLite file (`~/.config/krypt/memory.db`). No heavy vector models (8 GB VRAM):
retrieval is **hybrid** = SQLite FTS5 keyword match + a pure-python token-overlap
rerank, which is honest and dependency-free.

Layers (Part 5 of the spec):
  working   — held in the planner's PlannerState (not here; it's per-run).
  episodic  — every past attempt: category, tools, findings, flag, verified, method.
  procedural— distilled "what WORKED": a technique keyed by category, with a win/loss
              count, promoted from verified solves.
  semantic  — general CTF facts (seeded; extensible).

