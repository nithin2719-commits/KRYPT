"""Budget accounting + progress scoring for the planner (Part 3/6/8).

Two jobs:
  1. Budget — a wall-clock / attempt / token ceiling the planner checks before every
     attempt, so a hard challenge stops cleanly instead of burning the session.
  2. progress_score — replaces the planner's boolean stagnation flag with a real
     number (new tools + new findings + a flag candidate appearing), so escalation
     fires on *lack of progress*, not just an exact repeat.

Token counts are estimates (len/4) — the router's providers return plain text, not
usage objects, so this is a deliberate rough tally, honest about being approximate.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class Budget:
    max_seconds: float = 600.0
    max_attempts: int = 8
    max_tokens: int = 400_000       # rough estimate ceiling (len/4)
    started: float = field(default_factory=time.time)
    attempts: int = 0
    tokens: int = 0

    def start(self):
        self.started = time.time()
        return self

    def tick_attempt(self):
        self.attempts += 1

    def add_text(self, *chunks: str):
        self.tokens += sum(len(c or "") for c in chunks) // 4

    def elapsed(self) -> float:
        return time.time() - self.started

    def remaining_seconds(self) -> float:
        return max(0.0, self.max_seconds - self.elapsed())

    def exhausted(self) -> tuple[bool, str]:
        if self.attempts >= self.max_attempts:
            return True, f"attempt budget ({self.max_attempts}) reached"
        if self.elapsed() >= self.max_seconds:
            return True, f"time budget ({self.max_seconds:.0f}s) reached"
        if self.tokens >= self.max_tokens:
            return True, f"token budget (~{self.max_tokens}) reached"
        return False, ""

    def summary(self) -> str:
        return (f"{self.attempts} attempts · {self.elapsed():.0f}s · ~{self.tokens} tok")


def progress_score(new_tools: set, new_findings: set, got_candidate: bool) -> float:
    """How much did this attempt advance things? 0 = pure stagnation."""
    return (1.5 * len(new_tools) + 1.0 * len(new_findings) + (2.0 if got_candidate else 0.0))
