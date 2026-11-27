"""KRYPT Intelligent Task Planner, Tool Selector, Error Recovery & Verification Engine.

Profiles incoming targets (files, URLs, netcat services, or fileless briefings),
builds a prioritized multi-tier execution plan backed by available CLI tools,
plugin solvers, and live MCP servers, executes steps with retry/fallback error
recovery, and verifies flag candidates before acceptance or scoreboard submission.
"""
from __future__ import annotations

import math
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import detect, flags as flagmod
from .mcp_hub import get_mcp_hub
from .research import get_research_engine
from .solvers.registry import SolverContext, get_matching_solvers


_PLACEHOLDERS = (
    "flag{here", "flag{test", "flag{password", "flag{your_flag",
    "placeholder", "fake_flag", "fake_placeholder", "flag{example",
)


@dataclass
class ChallengeProfile:
    target: str
    kind: str
    category: str
    subkind: str = ""
    mime: str = ""
    file_size: int = 0
    entropy: float = 0.0
    cues: list[str] = field(default_factory=list)
    embedded_targets: list[tuple] = field(default_factory=list)
    flag_format: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "kind": self.kind,
            "category": self.category,
            "subkind": self.subkind,
            "mime": self.mime,
            "file_size": self.file_size,
            "entropy": round(self.entropy, 3),
            "cues": list(self.cues),
            "embedded_targets": [list(x) for x in self.embedded_targets],
            "flag_format": self.flag_format,
        }


@dataclass
class PlanStep:
    step_id: str
    tier: str
    tool: str
    rationale: str
    priority: int = 50
    timeout: int = 60
    retries: int = 0
    fallback: str = ""
    requires_permission: str = "read_only"
    available: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "tier": self.tier,
            "tool": self.tool,
            "rationale": self.rationale,
            "priority": self.priority,
            "timeout": self.timeout,
            "retries": self.retries,
            "fallback": self.fallback,
            "requires_permission": self.requires_permission,
            "available": self.available,
        }


@dataclass
class TaskPlan:
    profile: ChallengeProfile
    steps: list[PlanStep] = field(default_factory=list)
    selected_solvers: list[str] = field(default_factory=list)
    selected_mcps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
            "selected_solvers": list(self.selected_solvers),
            "selected_mcps": list(self.selected_mcps),
        }

    def summary(self) -> str:
        lines = [
            f"Profile: kind={self.profile.kind} cat={self.profile.category} cues={self.profile.cues or ['none']}",
            f"Plugins: {', '.join(self.selected_solvers) or 'none'}",
            f"MCPs   : {', '.join(self.selected_mcps) or 'none'}",
            "Steps  :",
        ]
        for i, s in enumerate(self.steps, 1):
            avail = "" if s.available else " [unavailable]"
            fb = f" (fallback: {s.fallback})" if s.fallback else ""
            lines.append(f"  {i}. [{s.tier}] {s.tool}{avail} — {s.rationale}{fb}")
        return "\n".join(lines)


def _quick_entropy(path: str, limit: int = 262144) -> float:
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit)
    except OSError:
        return 0.0
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def infer_flag_format(briefing: str = "", target: str = "") -> str:
    """Infer a flag regex from briefing text if explicit wrapper syntax is stated."""
    corpus = f"{briefing or ''}\n{target if (target and not os.path.isfile(target)) else ''}"
    m_fmt = re.search(
        r"(?:(?:flag|format)(?:\s*(?:format|is|:|=)){1,3}\s*)([a-zA-Z0-9_\-]+)\{",
        corpus,
        re.IGNORECASE,
    )
    if m_fmt:
        prefix = m_fmt.group(1)
        return rf"{re.escape(prefix)}\{{[^}}\n]{{1,200}}\}}"
    return ""


def profile_challenge(
    target: str = "",
    briefing: str = "",
    category: str = "auto",
    flag_format: str = "",
) -> ChallengeProfile:
    """Inspect target + briefing to build a structured ChallengeProfile."""
    t_str = (target or "").strip()
    brief = (briefing or "").strip()
    fmt = flag_format or os.environ.get("CTF_FLAG_FORMAT", "") or infer_flag_format(brief, t_str)

    cues: list[str] = []
    embedded = detect.extract_targets(brief) if brief else []
    kind = "briefing"
    subkind = ""
    mime = ""
    fsize = 0
    entropy = 0.0
    sample_text = brief

    if t_str and (os.path.isfile(t_str) or t_str.startswith(("http://", "https://")) or ":" in t_str):
        info = detect.classify(t_str)
        kind = info.kind
        subkind = info.subkind
        mime = info.mime
    elif t_str:
        kind = "string"
        sample_text = f"{brief}\n{t_str}".strip()

    if kind == "file" and os.path.isfile(t_str):
        try:
            fsize = os.path.getsize(t_str)
            entropy = _quick_entropy(t_str)
            if entropy > 7.5:
                cues.append("high_entropy")
            with open(t_str, "rb") as fh:
                head = fh.read(32768)
            if head.startswith(b"\x7fELF"):
                cues.append("elf_binary")
                if b"/lib64/ld-linux" not in head and b"/lib/ld-linux" not in head:
                    cues.append("static_or_minimal_elf")
            elif head.startswith(b"PK"):
                cues.append("zip_container")
            elif head.startswith(b"\x89PNG"):
                cues.append("png_image")
            if subkind in ("text", "data") or fsize < 256 * 1024:
                sample_text = (brief + "\n" + head.decode("latin-1", "replace")).strip()
        except OSError:
            pass

    low = sample_text.lower()
    if any(k in low for k in ("n =", "n=", "e =", "e=", "-----begin")):
        cues.append("rsa_params")
    if "eyj" in low and "." in sample_text:
        cues.append("jwt_token")
    if re.search(r"(?:flag|input|buf|c|v|x)\[\d+\]\s*[^=]*==", sample_text):
        cues.append("z3_equations")
    if any(k in low for k in ("ook.", "brainfuck")) or (sum(1 for c in sample_text if c in "><+-.,[]") > 12):
        cues.append("esolang_bf")
    if kind == "url":
        if "?" in t_str and "=" in t_str:
            cues.append("query_params")
        if t_str.startswith("https://"):
            cues.append("https")
    if embedded:
        cues.append("embedded_remote_target")

    resolved_cat = (category or "auto").lower()
    if resolved_cat == "auto":
        if kind == "file":
            resolved_cat = subkind or "misc"
            if resolved_cat in ("text", "data") and any(c in cues for c in ("rsa_params", "z3_equations", "esolang_bf")):
                resolved_cat = "crypto"
        elif kind == "url":
            resolved_cat = "web"
        elif kind == "netcat":
            resolved_cat = "network"
        elif "rsa_params" in cues or "z3_equations" in cues or "esolang_bf" in cues or kind == "string":
            resolved_cat = "crypto"
        elif embedded:
            resolved_cat = "web" if embedded[0][0] == "url" else "network"
        else:
            resolved_cat = "misc"

    return ChallengeProfile(
        target=t_str,
        kind=kind,
        category=resolved_cat,
        subkind=subkind,
        mime=mime,
        file_size=fsize,
        entropy=entropy,
        cues=cues,
        embedded_targets=embedded,
        flag_format=fmt,
    )


def build_plan(
    target: str = "",
    briefing: str = "",
    category: str = "auto",
    flag_format: str = "",
    allow_mcp: bool = True,
    allow_active: bool = False,
) -> TaskPlan:
    """Construct an ordered, capability-aware multi-tier execution plan."""
    prof = profile_challenge(target=target, briefing=briefing, category=category, flag_format=flag_format)
    research = get_research_engine()
    hub = get_mcp_hub()

    steps: list[PlanStep] = [
        PlanStep(
            step_id="tier1_instant",
            tier="tier1_instant",
            tool="flags.scan + decoders.magic",
            rationale="Zero-cost plaintext, base64/hex, and recursive BFS codec sweep",
            priority=100,
            timeout=10,
        )
    ]

    # Match plugin solvers via registry
    combined = briefing or ""
    if prof.kind == "file" and os.path.isfile(prof.target):
        try:
            with open(prof.target, "r", errors="replace") as fh:
                combined = (combined + "\n" + fh.read(40000)).strip()
        except OSError:
            pass
    elif prof.target and prof.kind not in ("url", "netcat"):
        combined = f"{combined}\n{prof.target}".strip()

    ctx = SolverContext(
        target=prof.target,
        briefing=briefing,
        combined_text=combined,
        category=prof.category,
        workdir="",
    )
    matched = get_matching_solvers(ctx)
    selected_solvers = [s.name for s in matched]

    for s in matched:
        # Skip slow sidechannel in initial plan unless specifically rev and no high-priority hit
        if s.name == "sidechannel" and prof.category not in ("rev", "binary"):
            continue
        steps.append(PlanStep(
            step_id=f"plugin_{s.name}",
            tier="tier2_plugin",
            tool=f"solver:{s.name}",
            rationale=s.description or f"Execute {s.name} plugin",
            priority=s.priority,
            timeout=45 if s.name == "symbolic_crackme" else 30,
            retries=1 if prof.kind == "url" else 0,
        ))

    # Deterministic category triage pipeline
    if prof.kind in ("file", "url", "netcat"):
        recommended_cli = research.recommend_pipeline(
            "rev" if prof.category == "binary" else prof.category
        )
        steps.append(PlanStep(
            step_id="tier2_deterministic_triage",
            tier="tier2_triage",
            tool="pipeline:" + (",".join(recommended_cli[:5]) or prof.category),
            rationale=f"Run deterministic {prof.category} triage & recursive artifact extraction",
            priority=60,
            timeout=120,
            retries=1 if prof.kind in ("url", "netcat") else 0,
        ))

    # MCP server selection (live & permission-aware)
    selected_mcps: list[str] = []
    if allow_mcp:
        mcp_cat = "rev" if prof.category == "binary" else prof.category
        candidates = hub.servers_for_category(mcp_cat, check_health=False)
        for srv in candidates:
            tier_perm = srv.get("permission_tier", "read_only")
            if tier_perm == "active" and not allow_active:
                continue
            selected_mcps.append(srv["name"])
            steps.append(PlanStep(
                step_id=f"mcp_{srv['name']}",
                tier="tier2_mcp",
                tool=f"mcp:{srv['name']}",
                rationale=srv["description"][:100],
                priority=52 if srv["name"] in ("ghidra", "hexstrike-ai", "radare2", "playwright") else 40,
                timeout=60,
                retries=1,
                fallback="cli/swarm",
                requires_permission=tier_perm,
                available=srv["ready"],
            ))

    steps.append(PlanStep(
        step_id="tier3_swarm_ai",
        tier="tier3_swarm",
        tool="swarm + specialist agents",
        rationale="Escalate unsolved challenge with blackboard context to domain specialist & AI race",
        priority=20,
        timeout=240,
        fallback="agy_handoff",
        requires_permission="analysis",
    ))

    steps.sort(key=lambda s: -s.priority)
    return TaskPlan(
        profile=prof,
        steps=steps,
        selected_solvers=selected_solvers,
        selected_mcps=selected_mcps,
    )


def execute_with_recovery(
    fn: Callable[[], Any],
    *,
    retries: int = 1,
    backoff: float = 0.4,
    fallback_fn: Optional[Callable[[], Any]] = None,
    step_name: str = "step",
) -> tuple[Any, dict[str, Any]]:
    """Run `fn` with bounded retry/backoff and optional fallback on failure."""
    t0 = time.time()
    errors: list[str] = []
    for attempt in range(max(1, retries + 1)):
        try:
            res = fn()
            return res, {
                "step": step_name,
                "ok": True,
                "attempts": attempt + 1,
                "used_fallback": False,
                "errors": errors,
                "duration_s": round(time.time() - t0, 3),
            }
        except Exception as exc:
            errors.append(f"attempt {attempt + 1}: {type(exc).__name__}: {exc}")
            if attempt < retries:
                time.sleep(backoff * (attempt + 1))

    if fallback_fn is not None:
        try:
            res = fallback_fn()
            return res, {
                "step": step_name,
                "ok": True,
                "attempts": retries + 1,
                "used_fallback": True,
                "errors": errors,
                "duration_s": round(time.time() - t0, 3),
            }
        except Exception as exc:
            errors.append(f"fallback: {type(exc).__name__}: {exc}")

    return None, {
        "step": step_name,
        "ok": False,
        "attempts": retries + 1,
        "used_fallback": fallback_fn is not None,
        "errors": errors,
        "duration_s": round(time.time() - t0, 3),
    }


def _verify_binary_input(binary_path: str, candidate_input: str) -> bool:
    """Re-execute a local crackme ELF with candidate_input to confirm success output."""
    if not (binary_path and os.path.isfile(binary_path) and os.access(binary_path, os.X_OK)):
        return False
    try:
        with open(binary_path, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                return False
    except OSError:
        return False

    success_words = ("correct", "success", "flag{", "ctf{", "access granted", "well done", "you win")
    for use_stdin in (False, True):
        try:
            cmd = [binary_path] if use_stdin else [binary_path, candidate_input]
            inp = (candidate_input + "\n").encode("utf-8", "replace") if use_stdin else None
            proc = subprocess.run(cmd, input=inp, capture_output=True, timeout=2)
            out = (proc.stdout + proc.stderr).decode("latin-1", "replace").lower()
            if any(w in out for w in success_words):
                return True
        except Exception:
            continue
    return False


def verify_flag_candidate(
    flag_entry: dict[str, Any] | str,
    flag_format: str = "",
    *,
    target: str = "",
    recovered_input: str = "",
) -> dict[str, Any]:
    """Validate, calibrate confidence, and verify a candidate flag."""
    if isinstance(flag_entry, str):
        entry = {"flag": flag_entry, "confidence": 50, "kind": "unknown", "source": "unknown"}
    else:
        entry = dict(flag_entry)

    raw_flag = str(entry.get("flag") or "").strip()
    clean_flag = raw_flag
    if clean_flag.endswith(".") and not clean_flag.endswith("..."):
        clean_flag = clean_flag[:-1].strip()
    clean_flag = re.sub(r"^['\"]|['\"]$", "", clean_flag).strip()
    if clean_flag.endswith(".") and not clean_flag.endswith("..."):
        clean_flag = clean_flag[:-1].strip()

    notes: list[str] = []
    if not clean_flag:
        return {"verified": False, "flag": "", "confidence": 0, "notes": ["empty candidate"]}

    if any(ord(c) < 32 or ord(c) == 127 for c in clean_flag):
        return {"verified": False, "flag": clean_flag, "confidence": 0, "notes": ["contains non-printable control characters"]}

    low = clean_flag.lower()
    if any(p in low for p in _PLACEHOLDERS):
        return {"verified": False, "flag": clean_flag, "confidence": 0, "notes": ["placeholder rejected"]}

    # Check format regex
    fmt = (flag_format or os.environ.get("CTF_FLAG_FORMAT") or "").strip()
    if fmt:
        try:
            if not re.search(fmt, clean_flag):
                return {"verified": False, "flag": clean_flag, "confidence": 0, "notes": [f"does not match format {fmt}"]}
            notes.append("matches event flag format")
        except re.error:
            pass

    # Use flags.scan_text validation for structural sanity if wrapped
    if "{" in clean_flag and "}" in clean_flag:
        scanned = flagmod.scan_text(clean_flag, format_hint=fmt)
        if not scanned:
            return {"verified": False, "flag": clean_flag, "confidence": 10, "notes": ["failed flag structural filter"]}

    conf = entry.get("confidence", 50)
    if isinstance(conf, float) and 0 < conf <= 1.0:
        conf = int(round(conf * 100))
    conf = int(conf) if isinstance(conf, (int, float)) else 50

    if recovered_input and target and os.path.isfile(target):
        if _verify_binary_input(target, recovered_input):
            conf = max(conf, 98)
            notes.append("re-execution confirmed binary success state")

    return {
        "verified": conf >= 50,
        "flag": clean_flag,
        "confidence": min(100, max(0, conf)),
        "kind": entry.get("kind", "flag"),
        "source": entry.get("source", "planner"),
        "notes": notes,
    }
