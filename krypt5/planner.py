"""Planner-directed specialist orchestration — KRYPT's D-CIPHER-style brain.

Evidence from the autonomous-CTF literature (cited in docs) is blunt about what
actually moves solve rate:

  * D-CIPHER (arXiv:2502.10931) — a *persistent Planner* that delegates to
    *transient specialist Executors* and revises on their feedback. Ablating the
    Planner drops the solve rate 19% -> 14%: the planner is the load-bearing part.
  * EnIGMA (arXiv:2409.16165) — context management (compact summaries) beats piling
    on agents.
  * STRIATUM-CTF (arXiv:2603.22577) — structured, typed tool feedback over free text.

KRYPT already has the pieces a flat agent needs (router + failover, MCP hub,
decode-ladder, RSA-lab, GPU crack, injection/decoy defence). What it lacked was the
*planner*. This module adds exactly that and nothing more:

  OBSERVE -> CLASSIFY -> PLAN -> DELEGATE -> ANALYZE -> VERIFY -> UPDATE

The Planner runs the existing `agent.solve()` as its Executor. Its value over a
single flat solve() is real and measurable on multi-step challenges (the L3m0n
class Nithin lost on):
  1. carries a compact EVIDENCE LOG between attempts, so attempt N+1 builds on N;
  2. escalates to a stronger brain when attempts STAGNATE (no new findings);
  3. pivots the specialist category when one domain dead-ends;
  4. VERIFIES a candidate flag was *derived from evidence* before accepting it
     (never counts a guessed/announced flag as solved).

Deliberately small — the orchestration backbone is deterministic and unit-testable
with a stub router; brains are only consulted for the actual solving work.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import agent, categories
from .tools import (DEFAULT_FLAG_RE, is_placeholder_flag, is_self_labeled_decoy)
from .recipes import plausible_flag
from .budget import Budget, progress_score

OnEvent = Optional[Callable[[str, str], None]]


# --- escalation ladder: progressively stronger brains floated via `prefer=` ----
# None = the category's default (fast completion brains first). Each later tier
# floats a stronger brain to the front WITHOUT disabling failover to the rest, so a
# dead brain (e.g. agy quota) is simply skipped — the ladder stays robust.
_ESCALATION = [None, "nvidia", "agy-hydrogen", "anthropic", "claude-cli"]

# adjacent categories to pivot to when a domain dead-ends (cheap breadth)
_PIVOTS = {
    "crypto": ["misc", "rev"],
    "rev": ["pwn", "misc"],
    "pwn": ["rev", "misc"],
    "web": ["misc", "crypto"],
    "forensics": ["stego", "misc"],
    "stego": ["forensics", "misc"],
    "osint": ["misc", "web"],
    "misc": ["crypto", "forensics"],
}


@dataclass
class EvidenceCard:
    """The compact, structured report every specialist attempt returns (STRIATUM
    typed-feedback / D-CIPHER task-summary). Kept small on purpose — this is what
    gets carried into the next attempt's context, not the whole transcript."""
    task: str
    category: str
    brain: str
    tools_used: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    open_questions: list[str] = field(default_factory=list)
    flag_candidate: Optional[str] = None
    verified: bool = False
    method: str = ""
    steps: int = 0

    def render(self) -> str:
        L = [f"[{self.category} via {self.brain}, {self.steps} steps] {self.task}"]
        if self.tools_used:
            L.append("  tools: " + ", ".join(self.tools_used[:8]))
        for f in self.findings[:6]:
            L.append("  • " + f)
        if self.open_questions:
            L.append("  open: " + "; ".join(self.open_questions[:3]))
        if self.flag_candidate:
            tag = "VERIFIED" if self.verified else "unverified"
            L.append(f"  candidate flag ({tag}): {self.flag_candidate}")
        return "\n".join(L)


@dataclass
class PlannerState:
    objective: str
    category: str
    cards: list[EvidenceCard] = field(default_factory=list)
    tier: int = 0                     # index into _ESCALATION
    stagnation: int = 0               # consecutive attempts with no new evidence
    tried: set = field(default_factory=set)   # (category, tier) pairs already run
    seen_tools: set = field(default_factory=set)
    seen_findings: set = field(default_factory=set)
    prior: str = ""                   # recalled knowledge from persistent memory

    def context(self) -> str:
        parts = []
        if self.prior:
            parts.append(self.prior)
        if self.cards:
            parts.append("EVIDENCE LOG (what earlier attempts established):\n" +
                         "\n".join(c.render() for c in self.cards[-6:]))
        return "\n\n".join(parts)


@dataclass
class PlanResult:
    flag: Optional[str]
    verified: bool
    attempts: int
    state: PlannerState
    method: str = ""

    @property
    def solved(self) -> bool:
        return self.flag is not None

    @property
    def brains_used(self) -> list:
        seen, out = set(), []
        for c in self.state.cards:
            if c.brain and c.brain not in seen and c.brain != "—":
                seen.add(c.brain); out.append(c.brain)
        return out

    @property
    def steps(self) -> int:
        return sum(c.steps for c in self.state.cards)


# ---------------------------------------------------------------------------
# evidence extraction + verification (deterministic — no brain needed)
# ---------------------------------------------------------------------------
_TOOL_RE = re.compile(r"step \d+ \[(\w+)\]\s*(.+)")


def card_from_result(task: str, cat: str, res: "agent.SolveResult") -> EvidenceCard:
    """Summarise a solve() attempt into a compact evidence card, heuristically —
    which tools ran, what intermediate (non-flag) outputs appeared, open questions."""
    tools, findings = [], []
    for line in res.log:
        m = _TOOL_RE.match(line)
        if m:
            kind, cmd = m.group(1), m.group(2)
            tools.append(f"{kind}:{cmd.split(chr(10))[0][:48]}")
        # pull a short note from the observation tail
        if "-> " in line:
            obs = line.split("-> ", 1)[1].strip()
            if obs and "flag{" not in obs.lower() and len(obs) > 8:
                findings.append(obs[:120])
    brain = res.brains_used[-1] if res.brains_used else "—"
    oq = [] if res.solved else ["not solved at this tier — needs a different "
                                "transform/tool or a stronger brain"]
    return EvidenceCard(task=task, category=cat, brain=brain,
                        tools_used=tools[:8], findings=findings[:6],
                        open_questions=oq, flag_candidate=res.flag,
                        method=res.method, steps=res.steps)


def verify_flag(flag: Optional[str], res: "agent.SolveResult",
                expect_prefix: str = "") -> tuple[bool, str]:
    """Independent verification gate (Part 7). A flag is accepted only when it is
    well-formed, not a known decoy/placeholder, matches the expected format, AND was
    DERIVED FROM EVIDENCE — i.e. it appears in the attempt's own tool output or
    recipe, not merely asserted by a model. Deterministic solvers (auto/ladder/rsa)
    are evidence by construction."""
    if not flag:
        return False, "no candidate"
    if not plausible_flag(flag) and "{" in flag:
        # deterministic methods may yield a legitimately odd inner; only reject a
        # malformed brace-flag from the agent path
        if res.method == "agent":
            return False, "implausible flag shape"
    if is_placeholder_flag(flag):
        return False, "template placeholder (e.g. L3m0n{...} sample)"
    if is_self_labeled_decoy(flag):
        return False, "self-labelled decoy"
    if expect_prefix and not flag.lower().startswith(expect_prefix.lower()):
        return False, f"wrong prefix (want {expect_prefix})"
    # deterministic wins are evidence by construction
    if res.method in ("auto", "ladder", "rsa"):
        return True, f"derived by {res.method}"
    # agent win: the flag must actually appear in a tool observation / transcript,
    # not be a bare unsupported assertion.
    blob = "\n".join(res.log) + "\n" + "\n".join(
        t.get("content", "") for t in res.transcript)
    if flag in blob:
        return True, "appears in derived tool output"
    # it only showed up in the model's prose with no supporting observation
    return False, "asserted by model but not supported by any tool output"


def _store(memory, cid, category, card, res, prefix, verified):
    """Record an attempt into persistent memory (best-effort, never fatal)."""
    try:
        memory.remember(cid, category, brains=res.brains_used,
                        tools=card.tools_used, findings=card.findings,
                        flag=res.flag, prefix=prefix, verified=verified,
                        method=res.method, steps=res.steps)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# the Planner
# ---------------------------------------------------------------------------
def run(challenge: str, workdir: str, router, *,
        flag_pattern: str = DEFAULT_FLAG_RE, expect_prefix: str = "",
        hub=None, max_attempts: int = 6, steps_per_attempt: int = 8,
        step_timeout: int = 40, on_event: OnEvent = None,
        memory=None, budget: Budget = None) -> PlanResult:
    """Persistent planner over transient specialist executors, with optional
    persistent memory (prior-knowledge recall + resume) and a budget ceiling."""
    def emit(kind, detail=""):
        if on_event:
            on_event(kind, detail)

    # OBSERVE + CLASSIFY
    cat = categories.detect(challenge, workdir)
    state = PlannerState(objective=challenge.strip() or "(work from the files)",
                         category=cat)
    emit("plan-classify", cat)

    # MEMORY: resume an exact prior solve instantly; recall techniques for similar ones
    cid = None
    if memory is not None:
        from .memory import chal_id as _chal_id
        manifest = agent._manifest(workdir)
        cid = _chal_id(challenge, manifest)
        rflag = memory.resume(cid)
        if rflag and (not expect_prefix or rflag.lower().startswith(expect_prefix.lower())):
            emit("plan-resume", f"{rflag} (verified in a previous run)")
            card = EvidenceCard(task="memory resume", category=cat, brain="memory",
                                flag_candidate=rflag, verified=True, method="memory")
            state.cards.append(card)
            return PlanResult(flag=rflag, verified=True, attempts=0, state=state,
                              method="memory")
        try:
            recall = memory.recall(cat, challenge)
            state.prior = recall.render()
            if state.prior:
                emit("plan-recall", f"{len(recall.procedural)} techniques, "
                                    f"{len(recall.semantic)} facts")
        except Exception:
            pass

    available = {p.name for p in getattr(router, "providers", []) if p.available()} \
        if hasattr(router, "providers") else set()
    budget = budget or Budget(max_attempts=max_attempts)
    budget.start()

    for attempt in range(1, max_attempts + 1):
        done, why = budget.exhausted()
        if done:
            emit("plan-budget", f"stopping: {why}")
            break
        budget.tick_attempt()
        # PLAN — choose (category, brain tier) for this attempt
        cur_cat = state.category
        tier_name = _ESCALATION[min(state.tier, len(_ESCALATION) - 1)]
        # skip an escalation brain that isn't configured/available
        while tier_name and available and tier_name not in available \
                and state.tier < len(_ESCALATION) - 1:
            state.tier += 1
            tier_name = _ESCALATION[min(state.tier, len(_ESCALATION) - 1)]
        prefer = tier_name or categories.preferred_brain(cur_cat)
        key = (cur_cat, state.tier)
        emit("plan-attempt", f"#{attempt} {cur_cat} tier={state.tier}"
                             f"{' prefer=' + prefer if prefer else ''}")

        # DELEGATE — run the specialist executor (reuses the full solve pipeline:
        # deterministic pre-pass + ReAct), seeded with the evidence log so far.
        ctx = state.context()
        res = agent.solve(challenge, workdir, router,
                          flag_pattern=flag_pattern, expect_prefix=expect_prefix,
                          max_steps=steps_per_attempt, step_timeout=step_timeout,
                          hub=hub, prefer=prefer, context=ctx,
                          on_event=lambda k, d="": emit(f"exec:{k}", d))
        budget.add_text(ctx, challenge, *res.log)   # rough token accounting

        # ANALYZE — compact evidence card
        task = f"solve as {cur_cat}" + (f" (tier {state.tier})" if state.tier else "")
        card = card_from_result(task, cur_cat, res)

        # VERIFY before accepting (Part 7)
        if res.flag:
            ok, why = verify_flag(res.flag, res, expect_prefix)
            card.verified = ok
            if ok:
                card.findings.insert(0, f"flag verified: {why}")
                state.cards.append(card)
                if memory is not None and cid:
                    _store(memory, cid, cur_cat, card, res, expect_prefix, verified=True)
                emit("plan-verified", f"{res.flag}  [{res.method}: {why}]")
                return PlanResult(flag=res.flag, verified=True,
                                  attempts=attempt, state=state, method=res.method)
            emit("plan-reject", f"{res.flag} rejected: {why}")
            card.findings.insert(0, f"candidate {res.flag} REJECTED: {why}")
            card.flag_candidate = None   # don't carry a rejected flag forward

        state.cards.append(card)
        state.tried.add(key)
        if memory is not None and cid:
            _store(memory, cid, cur_cat, card, res, expect_prefix, verified=False)

        # UPDATE — progress SCORE (not just a repeat check): new tools/findings/candidate
        new_tools = set(card.tools_used) - state.seen_tools
        new_find = set(card.findings) - state.seen_findings
        state.seen_tools |= set(card.tools_used)
        state.seen_findings |= set(card.findings)
        score = progress_score(new_tools, new_find, bool(card.flag_candidate))
        progressed = score >= 1.0
        state.stagnation = 0 if progressed else state.stagnation + 1
        emit("plan-update", f"attempt #{attempt}: progress={score:.1f} "
             f"(+{len(new_tools)} tools, +{len(new_find)} findings) · {budget.summary()}")

        # decide the next move: escalate the brain on stagnation; once the ladder is
        # exhausted at this category, pivot to an adjacent category and reset the tier.
        if not progressed or res.method == "none":
            if state.tier < len(_ESCALATION) - 1:
                state.tier += 1
                emit("plan-escalate", f"-> tier {state.tier} "
                     f"({_ESCALATION[min(state.tier, len(_ESCALATION)-1)] or 'default'})")
            else:
                pivots = [c for c in _PIVOTS.get(cur_cat, ["misc"])
                          if (c, 0) not in state.tried]
                if pivots:
                    state.category = pivots[0]
                    state.tier = 0
                    emit("plan-pivot", f"{cur_cat} -> {state.category}")
                else:
                    emit("plan-exhausted", "ladder + pivots exhausted")
                    break

    emit("plan-giveup", f"{len(state.cards)} attempts, no verified flag")
    return PlanResult(flag=None, verified=False,
                      attempts=len(state.cards), state=state, method="none")
