"""Multi-Agent Swarm Orchestrator for KRYPT.

Coordinates specialized domain agents (Pwn, Rev, Crypto, Web, Forensics, Osint)
around a shared blackboard:
  1. Primary specialist handles initial deep analysis.
  2. Intermediate discoveries (hashes, carved files, tokens, endpoints) are posted to the blackboard.
  3. Complementary specialists automatically pick up blackboard artifacts (e.g. Forensics carves a ZIP -> Crypto cracks it with rockyou -> Rev decompiles the binary).
  4. Concurrent specialist racing: the first verified flag claims victory and synchronizes with the Vault.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Set

from .detect import classify
from .research import get_research_engine
from .specialists import get_specialist, SPECIALISTS_MAP

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.join(ROOT, "workspace")


class SwarmBlackboard:
    """Shared memory and intermediate artifact blackboard for the agent swarm."""

    def __init__(self, challenge_id: str = ""):
        self.challenge_id = challenge_id
        self.clues: List[str] = []
        self.hashes: List[str] = []
        self.credentials: List[Dict[str, str]] = []
        self.endpoints: List[str] = []
        self.carved_artifacts: List[str] = []
        self.candidate_flags: List[Dict[str, Any]] = []
        self.winning_flag: Optional[str] = None
        self.winning_specialist: Optional[str] = None
        self._seen_flags: Set[str] = set()

    def post_flag(self, flag: str, specialist: str, confidence: int = 100, proof: str = "") -> bool:
        flag = (flag or "").strip()
        if not flag or flag in self._seen_flags:
            return False
        self._seen_flags.add(flag)
        entry = {
            "flag": flag,
            "specialist": specialist,
            "confidence": confidence,
            "proof": proof,
            "timestamp": time.time(),
        }
        self.candidate_flags.append(entry)
        if not self.winning_flag:
            self.winning_flag = flag
            self.winning_specialist = specialist
            return True
        return False

    def post_artifact(self, path: str) -> None:
        if os.path.isfile(path) and path not in self.carved_artifacts:
            self.carved_artifacts.append(path)

    def ingest_steps(self, steps: List[dict]) -> None:
        """Extract intermediate artifacts, URLs, and hashes from triage steps onto the blackboard."""
        url_re = re.compile(r"https?://[^\s\"'<>)\]]+")
        hash_re = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
        for st in steps or []:
            for art in (st.get("artifacts") or []):
                self.post_artifact(art)
            out = str(st.get("output") or "")
            if not out:
                continue
            for u in url_re.findall(out):
                if u not in self.endpoints and len(self.endpoints) < 40:
                    self.endpoints.append(u)
            for h in hash_re.findall(out):
                if h not in self.hashes and len(self.hashes) < 30:
                    self.hashes.append(h)
            sname = str(st.get("step") or "")
            if sname in ("web-fingerprint", "forms", "symbols", "checksec", "osint-entities"):
                clue = f"[{sname}] {st.get('summary', '')}"
                if clue not in self.clues:
                    self.clues.append(clue)

    def to_dict(self) -> dict:
        return {
            "clues_count": len(self.clues),
            "clues": self.clues[:20],
            "hashes": self.hashes,
            "endpoints": self.endpoints,
            "carved_count": len(self.carved_artifacts),
            "carved_artifacts": self.carved_artifacts[:20],
            "candidate_flags": self.candidate_flags,
            "winning_flag": self.winning_flag,
            "winning_specialist": self.winning_specialist,
        }


class SwarmCoordinator:
    """Orchestrates multi-agent swarm solving."""

    def __init__(self, event: str = "default", flag_format: str = ""):
        self.event = event or "default"
        self.flag_format = flag_format
        self.research = get_research_engine()

    def select_specialists(self, category: str, target: str, briefing: str) -> List[str]:
        """Select primary and secondary specialists based on challenge characteristics."""
        cat = (category or "auto").lower()
        if cat in SPECIALISTS_MAP:
            primary = cat
        else:
            t = classify(target) if target else None
            sub = (t.subkind if t else "").lower()
            if sub in ("binary", "elf", "pe"):
                primary = "rev"
            elif sub in ("pcap", "image", "audio", "pdf"):
                primary = "forensics"
            elif sub in ("web", "url"):
                primary = "web"
            elif sub in ("text", "data"):
                primary = "crypto"
            else:
                primary = "rev"

        secondaries = {
            "rev": "crypto",
            "pwn": "rev",
            "forensics": "crypto",
            "web": "crypto",
            "crypto": "rev",
            "osint": "web",
        }
        sec = secondaries.get(primary, "crypto")
        return [primary, sec]

    def solve(
        self,
        target: str = "",
        briefing: str = "",
        category: str = "auto",
        flag_format: str = "",
        timeout: int = 300,
    ) -> dict:
        """Run the swarm: initial triage -> blackboard population -> primary + blackboard specialist handoff."""
        from gui import server as gui_server

        fmt = flag_format or self.flag_format
        blackboard = SwarmBlackboard()

        # Step 1: Fast initial triage pass
        base_solve = gui_server.solve(
            target=target,
            description=briefing,
            use_ai=False,
            category=category,
            event=self.event,
            engine="triage",
            flag_format=fmt,
        )

        # Check if Tier 1 already captured it
        if base_solve.get("flags"):
            top = base_solve["flags"][0]["flag"]
            blackboard.post_flag(top, "triage_magic_decoder", confidence=100)
            base_solve["swarm"] = blackboard.to_dict()
            return base_solve

        # Populate blackboard with triage discoveries
        workdir = base_solve.get("workdir", os.path.join(WORKSPACE, "swarm"))
        blackboard.ingest_steps(base_solve.get("steps", []))

        # Step 2: Select specialist agents
        specialist_keys = self.select_specialists(category, target, briefing)
        primary_key, secondary_key = specialist_keys[0], specialist_keys[1]

        primary_spec = get_specialist(primary_key)
        secondary_spec = get_specialist(secondary_key)

        evidence_text = base_solve.get("markdown", "")
        if blackboard.clues or blackboard.hashes or blackboard.endpoints:
            bb_summary = (
                f"\n\n[SwarmBlackboard] clues={len(blackboard.clues)} "
                f"hashes={blackboard.hashes[:5]} endpoints={blackboard.endpoints[:5]} "
                f"carved={blackboard.carved_artifacts[:5]}"
            )
            evidence_text += bb_summary

        # Step 3: Run primary specialist first (uses escalate race); if missed and
        # blackboard discovered secondary artifacts (hashes/endpoints/carved files),
        # hand off to complementary specialist without spawning duplicate parallel claude CLI runs.
        winner_result = None
        try:
            prim_res = primary_spec.solve(
                target=target,
                briefing=briefing,
                evidence=evidence_text,
                workdir=workdir,
                provider="all",
                flag_format=fmt,
                timeout=timeout,
            )
            if prim_res and prim_res.get("flags"):
                winner_result = prim_res
                blackboard.post_flag(prim_res["flags"][0]["flag"], primary_spec.title)
        except Exception as e:
            blackboard.clues.append(f"primary[{primary_key}] error: {e}")

        if not winner_result and (blackboard.carved_artifacts or blackboard.hashes or blackboard.endpoints):
            sec_target = blackboard.carved_artifacts[0] if blackboard.carved_artifacts else (
                blackboard.endpoints[0] if (not target and blackboard.endpoints) else target
            )
            sec_briefing = briefing
            if blackboard.hashes and secondary_key == "crypto":
                sec_briefing = f"{briefing}\nDiscovered hashes: {', '.join(blackboard.hashes[:5])}".strip()
            try:
                sec_res = secondary_spec.solve(
                    target=sec_target,
                    briefing=sec_briefing,
                    evidence=evidence_text,
                    workdir=workdir,
                    provider="api" if gui_server.ai_api.available() else "claude",
                    flag_format=fmt,
                    timeout=max(60, timeout // 2),
                )
                if sec_res and sec_res.get("flags"):
                    winner_result = sec_res
                    blackboard.post_flag(sec_res["flags"][0]["flag"], secondary_spec.title)
            except Exception as e:
                blackboard.clues.append(f"secondary[{secondary_key}] error: {e}")

        final_res = winner_result or base_solve
        final_res["swarm"] = blackboard.to_dict()
        return final_res


# Global singleton access
_SWARM_INSTANCE: Optional[SwarmCoordinator] = None


def get_swarm(event: str = "default", flag_format: str = "") -> SwarmCoordinator:
    global _SWARM_INSTANCE
    if _SWARM_INSTANCE is None:
        _SWARM_INSTANCE = SwarmCoordinator(event=event, flag_format=flag_format)
    else:
        if event:
            _SWARM_INSTANCE.event = event
        if flag_format:
            _SWARM_INSTANCE.flag_format = flag_format
    return _SWARM_INSTANCE
