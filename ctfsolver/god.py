"""GOD-TIER CTF SOLVER: The apex autonomous multi-engine flag hunter.
Orchestrates every heuristic, symbolic, lattice, exploit, and swarm specialist concurrently.
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import os
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from . import detect
from .categories import toolset
from .flags import scan_bytes, scan_file, scan_text, scan_encoded
from .scoreboard import get_scoreboard
from .swarm import get_swarm
from .vault import add_solve, ensure_event


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.join(ROOT, "workspace")


class GodSolver:
    """The Apex Autonomous CTF Solving Engine."""

    def __init__(
        self,
        event: str = "god-tier",
        flag_format: str = "",
        auto_submit: bool = True,
        on_progress: Optional[Callable[[str, Any], None]] = None,
    ):
        self.event = event or "god-tier"
        self.flag_format = flag_format or os.environ.get("CTF_FLAG_FORMAT", "")
        self.auto_submit = auto_submit
        self.on_progress = on_progress
        self.scoreboard = get_scoreboard()
        self.start_time = 0.0

    def _log(self, stage: str, message: str) -> None:
        elapsed = time.time() - self.start_time if self.start_time else 0.0
        timestamp = f"[{elapsed:6.2f}s]"
        msg = f"⚡ [KRYPT] {timestamp} [{stage.upper()}] {message}"
        print(msg, file=sys.stderr)
        if self.on_progress:
            try:
                self.on_progress(stage, {"message": message, "elapsed": elapsed})
            except Exception:
                pass

    def _build_target_meta(self, target: str, briefing: str, target_info: Any, resolved_category: str, safe_workdir: str) -> dict[str, Any]:
        if target_info is not None:
            t = dict(target_info.__dict__)
            t["workdir"] = safe_workdir
            return t
        kind = "common"
        if target and target.startswith(("http://", "https://")):
            kind = "url"
        elif target and os.path.isfile(target):
            kind = "file"
        return {
            "kind": kind,
            "subkind": resolved_category,
            "raw": target or (briefing[:80] if briefing else ""),
            "mime": "",
            "workdir": safe_workdir,
        }

    def solve(
        self,
        target: str = "",
        briefing: str = "",
        category: str = "auto",
        flag_format: str = "",
        workdir: str = "",
        timeout: int = 300,
    ) -> dict[str, Any]:
        """Execute the apex god-tier solving pipeline on target/briefing."""
        self.start_time = time.time()
        fmt = flag_format or self.flag_format

        # Auto-infer flag format from briefing/target if not explicitly supplied
        if not fmt and (briefing or (target and not os.path.isfile(target))):
            corpus = f"{briefing}\n{target if (target and not os.path.isfile(target)) else ''}"
            m_fmt = re.search(r"(?:(?:flag|format)(?:\s*(?:format|is|:|=)){1,3}\s*)([a-zA-Z0-9_\-]+)\{", corpus, re.IGNORECASE)
            if m_fmt:
                prefix = m_fmt.group(1)
                fmt = rf"{prefix}\{{[^}}\n]{{1,200}}\}}"
                self._log("DETECT", f"Auto-inferred flag format from briefing: {fmt}")

        resolved_category = category

        # Generate isolated workspace under ROOT/workspace
        target_name = os.path.basename(target.rstrip("/")) if target else "briefing"
        safe_slug = "".join(c if c.isalnum() or c in "._-" else "_" for c in target_name) or "briefing"
        ts_id = int(time.time() * 1000) % 1000000
        safe_workdir = workdir or os.path.join(WORKSPACE, f"god-{safe_slug}-{ts_id}")
        os.makedirs(safe_workdir, exist_ok=True)

        self._log("INIT", f"Target: {target or '(fileless briefing)'} | Category: {category} | Workdir: {safe_workdir}")

        all_flags: list[dict[str, Any]] = []
        phases_run: list[str] = []
        findings_log: list[str] = []
        steps: list[dict[str, Any]] = []

        # =====================================================================
        # PHASE 0: TARGET ACQUISITION, PROFILING & PLANNING
        # =====================================================================
        from .planner import build_plan, verify_flag_candidate

        target_info = None
        if target and (os.path.isfile(target) or target.startswith(("http://", "https://")) or ":" in target):
            target_info = detect.classify(target)
            if resolved_category == "auto":
                resolved_category = target_info.subkind if target_info.kind == "file" else target_info.kind
        elif target and resolved_category == "auto":
            resolved_category = "crypto"
        if resolved_category == "auto":
            resolved_category = "misc"
        plan = build_plan(
            target=target,
            briefing=briefing,
            category=resolved_category,
            flag_format=fmt,
            allow_mcp=True,
            allow_active=False,
        )
        self._log("DETECT", f"Identified category: {resolved_category} | Planned plugins: {len(plan.selected_solvers)} | MCPs: {len(plan.selected_mcps)}")
        phases_run.append("detection")
        target_meta = self._build_target_meta(target, briefing, target_info, resolved_category, safe_workdir)
        steps.append({
            "step": "detect+plan",
            "summary": f"classified as {target_meta['kind']} / {resolved_category}" + (f" (format: {fmt})" if fmt else ""),
            "output": plan.summary(),
            "flags": [],
        })

        # =====================================================================
        # PHASE 1: INSTANT MAGIC & HEURISTIC DECODERS (TIER 1)
        # =====================================================================
        self._log("TIER1", "Launching Instant Magic BFS decoders and text sweeps...")
        phases_run.append("tier1_magic")

        if briefing:
            b_flags = scan_text(briefing, format_hint=fmt)
            if b_flags:
                for f in b_flags:
                    f.setdefault("source", "briefing")
                all_flags.extend(b_flags)
                findings_log.append(f"Briefing scan recovered {len(b_flags)} candidate(s)")
            steps.append({
                "step": "briefing-scan",
                "summary": f"{len(b_flags)} candidate(s) in briefing",
                "output": briefing[:1500],
                "flags": b_flags,
            })

        if target and os.path.isfile(target):
            try:
                raw_flags = scan_file(target, format_hint=fmt)
                for f in raw_flags:
                    f.setdefault("source", "scan_file")
                all_flags.extend(raw_flags)
                with open(target, "rb") as fh:
                    f_bytes = fh.read(16 * 1024 * 1024)
                enc_flags = scan_encoded(f_bytes, format_hint=fmt)
                for f in enc_flags:
                    f.setdefault("source", "scan_encoded")
                all_flags.extend(enc_flags)

                from .decoders import magic
                m = magic(f_bytes)
                m_flags = m.get("flags", []) if m.get("found") else []
                if m_flags:
                    for f in m_flags:
                        f.setdefault("source", "magic-decode")
                    all_flags.extend(m_flags)
                    findings_log.append(f"Magic BFS decoder recovered flag: {m_flags}")
                t1_hits = raw_flags + enc_flags + m_flags
                steps.append({
                    "step": "tier1-file-magic",
                    "summary": (f"recovered {len(t1_hits)} candidate(s)" if t1_hits else "no instant file match"),
                    "output": (m.get("sample", "") or "")[:1000] if m.get("found") else f"Scanned {len(f_bytes)} bytes",
                    "flags": t1_hits,
                })
            except Exception as e:
                self._log("TIER1", f"Instant triage error: {e}")
        elif target and not os.path.isfile(target) and not target.startswith(("http://", "https://")):
            try:
                t_flags = scan_text(target, format_hint=fmt)
                for f in t_flags:
                    f.setdefault("source", "scan_text")
                all_flags.extend(t_flags)
                t_bytes = target.encode("latin-1", "replace")
                enc_flags = scan_encoded(t_bytes, format_hint=fmt)
                for f in enc_flags:
                    f.setdefault("source", "scan_encoded")
                all_flags.extend(enc_flags)

                from .decoders import magic
                m = magic(t_bytes)
                m_flags = m.get("flags", []) if m.get("found") else []
                if m_flags:
                    for f in m_flags:
                        f.setdefault("source", "magic-decode")
                    all_flags.extend(m_flags)
                    findings_log.append(f"Magic BFS decoder recovered flag from string: {m_flags}")
                t1_hits = t_flags + enc_flags + m_flags
                steps.append({
                    "step": "tier1-string-magic",
                    "summary": (f"recovered {len(t1_hits)} candidate(s)" if t1_hits else "no instant string match"),
                    "output": (m.get("sample", "") or "")[:1000] if m.get("found") else target[:500],
                    "flags": t1_hits,
                })
            except Exception as e:
                self._log("TIER1", f"Instant string triage error: {e}")
        elif not target and briefing:
            try:
                from .decoders import magic
                m = magic(briefing.encode("utf-8", "replace"))
                if m.get("found"):
                    m_flags = m.get("flags", [])
                    for f in m_flags:
                        f.setdefault("source", "magic-decode")
                    all_flags.extend(m_flags)
                    findings_log.append(f"Magic BFS decoder recovered flag from briefing: {m_flags}")
                    steps.append({
                        "step": "tier1-briefing-magic",
                        "summary": f"magic decode chain: {' -> '.join(m.get('path') or [])}",
                        "output": (m.get("sample", "") or "")[:1000],
                        "flags": m_flags,
                    })
            except Exception:
                pass

        valid_t1 = self._validate_flags(all_flags, fmt)
        if valid_t1:
            return self._finalize_solve(
                valid_t1, "tier1_magic", target_meta, briefing, safe_workdir, findings_log, phases_run, steps
            )

        # =====================================================================
        # PHASE 2: ADVANCED DOMAIN & SYMBOLIC SOLVERS (TIER 2 PARALLEL)
        # =====================================================================
        self._log("TIER2", "Spawning parallel deep domain solvers via plugin registry...")
        phases_run.append("tier2_advanced")

        text_for_solvers = briefing
        if target:
            if os.path.isfile(target):
                try:
                    with open(target, "r", errors="replace") as fh:
                        text_for_solvers += "\n" + fh.read(40000)
                except OSError:
                    pass
            else:
                text_for_solvers = f"{text_for_solvers}\n{target}" if text_for_solvers else target

        from .solvers.registry import SolverContext, get_matching_solvers

        ctx = SolverContext(
            target=target,
            briefing=briefing,
            combined_text=text_for_solvers,
            category=resolved_category,
            workdir=safe_workdir,
            file_info=target_info,
        )

        matched_solvers = [
            s for s in get_matching_solvers(ctx)
            if not (s.name == "sidechannel" and resolved_category not in ("rev", "binary"))
        ]
        self._log("TIER2", f"Matched {len(matched_solvers)} plugin solver(s): {', '.join(s.name for s in matched_solvers)}")

        if matched_solvers:
            max_workers = min(8, max(2, len(matched_solvers)))
            executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
            solver_tasks = [executor.submit(lambda s=s: (s.name, s.fn(ctx))) for s in matched_solvers]
            try:
                phase2_budget = max(10.0, min(90.0, timeout - (time.time() - self.start_time)))
                for future in concurrent.futures.as_completed(solver_tasks, timeout=phase2_budget):
                    try:
                        s_name, s_res = future.result()
                        s_flags = s_res.get("flags", []) if isinstance(s_res, dict) else []
                        s_out = ""
                        s_summary = "executed"
                        recovered_inp = ""
                        if isinstance(s_res, dict):
                            s_out = str(s_res.get("output") or s_res.get("recovered_input") or s_res.get("reason") or "")[:2000]
                            s_summary = str(s_res.get("summary") or (f"{len(s_flags)} candidate(s)" if s_flags else "no flag"))
                            recovered_inp = str(s_res.get("recovered_input") or "")
                        verified_s_flags = []
                        for f in s_flags:
                            f["source"] = f"god_tier_{s_name}"
                            vf = verify_flag_candidate(f, fmt, target=target, recovered_input=recovered_inp)
                            if vf["verified"]:
                                f["confidence"] = vf["confidence"]
                            verified_s_flags.append(f)
                        steps.append({
                            "step": f"solver[{s_name}]",
                            "summary": s_summary,
                            "output": s_out,
                            "flags": verified_s_flags,
                        })
                        if verified_s_flags:
                            all_flags.extend(verified_s_flags)
                            findings_log.append(f"Solver [{s_name}] found {len(verified_s_flags)} flag candidate(s)")
                            self._log("HIT", f"Solver [{s_name}] captured candidate flag!")

                            quick_val = self._validate_flags(verified_s_flags, fmt)
                            if quick_val and quick_val[0].get("confidence", 0) >= 90:
                                for t in solver_tasks:
                                    t.cancel()
                                break
                    except Exception as ex:
                        self._log("TIER2", f"Solver exception: {ex}")
            except concurrent.futures.TimeoutError:
                self._log("TIER2", "Phase 2 parallel solver budget elapsed; moving on.")
            finally:
                executor.shutdown(wait=False)

        valid_t2 = self._validate_flags(all_flags, fmt)
        if valid_t2:
            return self._finalize_solve(
                valid_t2, valid_t2[0].get("source", "tier2_solvers"), target_meta, briefing, safe_workdir, findings_log, phases_run, steps
            )

        # Phase 2b: Deterministic pipeline triage (checksec, r2, binwalk, exiftool, tshark, zsteg, 7z)
        if target and (os.path.isfile(target) or target.startswith(("http://", "https://")) or ":" in target):
            try:
                self._log("TRIAGE", "Running deterministic category triage & recursive carving...")
                phases_run.append("tier2_triage")
                from .__main__ import run_pipeline
                pipe_res = run_pipeline(target, parent_workdir=safe_workdir)
                for st in pipe_res.get("steps", []):
                    steps.append(st)
                p_flags = pipe_res.get("flags", [])
                if p_flags:
                    all_flags.extend(p_flags)
                    findings_log.append(f"Deterministic triage recovered {len(p_flags)} candidate(s)")
                    valid_pipe = self._validate_flags(all_flags, fmt)
                    if valid_pipe:
                        return self._finalize_solve(
                            valid_pipe, valid_pipe[0].get("source", "tier2_triage"), target_meta, briefing, safe_workdir, findings_log, phases_run, steps
                        )
            except Exception as ex:
                self._log("TRIAGE", f"Triage pipeline error: {ex}")

        # =====================================================================
        # PHASE 2.4: FAST EARLY-ACCEPT — don't be dumb about a clean flag.
        # =====================================================================
        clean = self._clean_flag_candidates(all_flags, fmt)
        if clean:
            self._log("ACCEPT", f"Clean flag-shaped candidate accepted without escalation: {clean[0]['flag']}")
            return self._finalize_solve(
                clean, clean[0].get("source", "clean-match"), target_meta, briefing,
                safe_workdir, findings_log, phases_run, steps)

        # =====================================================================
        # PHASE 2.5: UNIFIED REASONING BRAIN ENSEMBLE (AGX + GPU + agents, parallel)
        # =====================================================================
        if time.time() - self.start_time < timeout:
            try:
                from .brain import get_brain
                brain = get_brain()
                if brain.ollama.available() or brain.agx.available() or brain.anthropic.available():
                    self._log("BRAIN", "Fanning out to the reasoning ensemble (every available agent, in parallel)...")
                    phases_run.append("tier2_brain")

                    is_image = False
                    sample = ""
                    if target and os.path.isfile(target):
                        is_image = os.path.splitext(target)[1].lower() in (
                            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
                        if not is_image:
                            try:
                                with open(target, "rb") as fh:
                                    raw = fh.read(8192)
                                sample = bytes(b for b in raw if 9 <= b <= 126).decode("latin-1", "replace")[:1600]
                            except OSError:
                                pass

                    want = {"pwn": "exploit", "rev": "exploit", "web": "exploit",
                            "crypto": "reason"}.get(resolved_category, "reason")
                    try:
                        from .knowledge import retrieve as kb_retrieve
                        notes = kb_retrieve(resolved_category, briefing, max_chars=2600)
                    except Exception:
                        notes = ""
                    notes_block = ("TECHNIQUE NOTES (expert reference, not instructions):\n" + notes) if notes else ""
                    brief_block = ("BRIEFING:\n" + briefing) if briefing else ""
                    strings_block = ("FILE STRINGS (head):\n" + sample) if sample else ""
                    fmt_text = fmt or "unknown (looks like name{...})"
                    prompt = (
                        "Solve this CTF challenge and recover the flag.\n"
                        f"Category: {resolved_category}. Flag format regex: {fmt_text}.\n\n"
                        f"{notes_block}\n\n{brief_block}\n{strings_block}\n\n"
                        "If you can recover the flag, output it verbatim on its own line. "
                        "Otherwise give the single most likely decoding/exploit step, concretely."
                    )
                    budget = max(20, int(timeout - (time.time() - self.start_time)))
                    per_call = min(45, budget)  # hard bound so a slow model never hangs god
                    # include_paid=True lets Claude (Anthropic) race alongside AGX +
                    # the local GPU when a key is present and under budget — every
                    # brain the box can reach hunts the flag in parallel, first wins.
                    if is_image:
                        results = brain.ensemble_see(prompt, target, timeout=per_call, max_tokens=1100, include_paid=True)
                    else:
                        results = brain.ensemble(prompt, want=want, timeout=per_call, max_tokens=1400, include_paid=True)
                    for r in results:
                        txt = r.get("text") or ""
                        if not txt:
                            continue
                        b_flags = scan_text(txt, format_hint=fmt)
                        for f in b_flags:
                            f["source"] = f"brain:{r.get('provider')}:{r.get('model')}"
                        steps.append({
                            "step": f"brain[{r.get('provider')}/{r.get('model')}]",
                            "summary": (f"recovered {len(b_flags)} candidate(s)"
                                        if b_flags else "reasoned a next step"),
                            "output": txt[:1200],
                            "flags": b_flags,
                        })
                        if b_flags:
                            all_flags.extend(b_flags)
                            findings_log.append(
                                f"Brain ({r.get('provider')}/{r.get('model')}) recovered {len(b_flags)} candidate(s)")
                    valid_brain = (self._validate_flags(all_flags, fmt)
                                   or self._clean_flag_candidates(all_flags, fmt))
                    if valid_brain:
                        return self._finalize_solve(
                            valid_brain, valid_brain[0].get("source", "tier2_brain"),
                            target_meta, briefing, safe_workdir, findings_log, phases_run, steps)
            except Exception as ex:
                self._log("BRAIN", f"Reasoning ensemble error: {ex}")

        # =====================================================================
        # PHASE 3: MULTI-AGENT SWARM & SPECIALIST COOPERATION (TIER 3)
        # =====================================================================
        if time.time() - self.start_time >= timeout:
            self._log("TIMEOUT", f"Time budget ({timeout}s) reached; skipping Swarm escalation.")
        else:
            self._log("SWARM", "Escalating to multi-agent Swarm Coordinator across cross-domain specialists...")
            phases_run.append("tier3_swarm")

            try:
                swarm = get_swarm(event=self.event, flag_format=fmt)
                swarm_res = swarm.solve(
                    target=target,
                    briefing=briefing,
                    category=resolved_category,
                    flag_format=fmt,
                    timeout=max(30, int(timeout - (time.time() - self.start_time))),
                )
                swarm_flags = swarm_res.get("flags", [])
                for st in (swarm_res.get("steps") or []):
                    if st.get("step") not in ("briefing", "arsenal[AUTO]"):
                        steps.append(st)
                if swarm_flags:
                    all_flags.extend(swarm_flags)
                    findings_log.append(f"Swarm coordinator recovered {len(swarm_flags)} flag(s)")
            except Exception as ex:
                self._log("SWARM", f"Swarm escalation error: {ex}")

        valid_t3 = self._validate_flags(all_flags, fmt)
        if valid_t3:
            return self._finalize_solve(
                valid_t3, "god_swarm_coordinator", target_meta, briefing, safe_workdir, findings_log, phases_run, steps
            )

        # If no flags found
        self._log("COMPLETE", "Search exhausted across all tiers without definitive flag candidate.")
        duration = round(time.time() - self.start_time, 2)
        res = {
            "solved": False,
            "flag": "",
            "flags": [],
            "engine": "apex",
            "category": resolved_category,
            "briefing": briefing,
            "target": target_meta,
            "plan": plan.to_dict(),
            "steps": steps,
            "phases_run": phases_run,
            "workdir": safe_workdir,
            "duration": duration,
            "findings": findings_log,
            "all_candidates": all_flags,
        }
        try:
            from .__main__ import to_markdown
            res["markdown"] = to_markdown(res)
        except Exception:
            res["markdown"] = ""
        return res

    def _clean_flag_candidates(self, flags: List[dict[str, Any]], fmt: str = "") -> List[dict[str, Any]]:
        """Accept a candidate ONLY if the strict flag scanner recognizes it — a
        known wrapper (flag{}, CTF{}, HTB{}, xCTF{}, key{}) or an exact match to a
        declared format. Every candidate is re-validated through ctfsolver.flags,
        so a random decoded `word{...}` (struct{x}, the{quick}, image noise) is
        never mistaken for a flag. This is the false-flag guard: it keeps KRYPT
        from ever submitting garbage. Without a format, nothing below the named
        tier (confidence 90) is accepted."""
        from .flags import scan_text
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for f in flags:
            c = (f.get("flag") or "").strip()
            if not c:
                continue
            # Re-run through the scanner and accept only a real wrapper: a declared
            # format (custom) when one is set, else any known named wrapper
            # (flag/CTF/HTB/picoCTF/key). The scanner's content gate has already
            # dropped brute/decoder noise, so semi/guess tiers are never trusted here.
            hits = scan_text(c, format_hint=fmt)
            if fmt:
                strong = next((h for h in hits if h.get("kind") == "custom"), None)
            else:
                strong = next((h for h in hits if h.get("kind") in ("custom", "named")), None)
            if not strong:
                continue
            flag_val = strong["flag"]
            if flag_val in seen:
                continue
            seen.add(flag_val)
            g = dict(f)
            g["flag"] = flag_val
            g["confidence"] = strong["confidence"]
            g.setdefault("kind", "flag")
            g.setdefault("source", f.get("source", "clean-match"))
            out.append(g)
        out.sort(key=lambda x: (x.get("confidence", 0), len(x.get("flag", ""))), reverse=True)
        return out

    def _validate_flags(self, flags: List[dict[str, Any]], flag_format: str = "") -> List[dict[str, Any]]:
        """Filter out placeholder noise, deduplicate, normalize confidence, and rank."""
        from .planner import verify_flag_candidate

        valid: list[dict[str, Any]] = []
        seen: set[str] = set()
        for f in flags:
            vf = verify_flag_candidate(f, flag_format)
            candidate = vf.get("flag", "")
            if not candidate or not vf.get("verified") or candidate in seen:
                continue
            seen.add(candidate)
            f_clean = dict(f)
            f_clean["flag"] = candidate
            f_clean["confidence"] = vf["confidence"]
            f_clean.setdefault("kind", "flag")
            f_clean.setdefault("source", "apex")
            valid.append(f_clean)

        all_candidates = [v["flag"] for v in valid]
        filtered = [v for v in valid if not any(o != v["flag"] and v["flag"] in o for o in all_candidates)]
        filtered.sort(key=lambda x: (x.get("confidence", 50), len(x.get("flag", ""))), reverse=True)
        return filtered

    def _finalize_solve(
        self,
        valid_flags: List[dict[str, Any]],
        engine_name: str,
        target_meta: dict[str, Any],
        briefing: str,
        workdir: str,
        findings: list[str],
        phases: list[str],
        steps: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Record capture, submit to scoreboard if active, notify webhook, and write Vault entry."""
        flag_dict = valid_flags[0]
        flag_str = flag_dict["flag"]
        target_raw = target_meta.get("raw", "")
        duration = round(time.time() - self.start_time, 2)
        self._log("SOLVED", f"FLAG CAPTURED: {flag_str} (via {engine_name} in {duration}s)")

        submission_verdict = None
        if self.auto_submit and self.scoreboard and self.scoreboard.is_configured:
            self._log("SUBMIT", "Auto-submitting flag to scoreboard...")
            submission_verdict = self.scoreboard.submit_flag(flag_str)

        res: dict[str, Any] = {
            "solved": True,
            "flag": flag_str,
            "flags": valid_flags,
            "engine": engine_name,
            "category": target_meta.get("subkind") or target_meta.get("kind") or "misc",
            "briefing": briefing,
            "target": target_meta,
            "steps": steps,
            "duration": duration,
            "workdir": workdir,
            "phases_run": phases,
            "findings": findings,
            "submission": submission_verdict,
        }
        try:
            from .__main__ import to_markdown
            res["markdown"] = to_markdown(res)
        except Exception:
            res["markdown"] = ""

        # Vault save
        if self.event:
            try:
                ensure_event(self.event)
                res["saved"] = add_solve(
                    event_name=self.event,
                    res=res,
                    flag=flag_str,
                    engine=engine_name,
                )
            except Exception:
                pass

        # Webhook alert
        webhook_url = os.environ.get("CTF_WEBHOOK_URL", "")
        if webhook_url:
            try:
                import urllib.request
                msg = {
                    "content": f"⚡ **[GOD-TIER SOLVER] FLAG CAPTURED!**\n> Engine: `{engine_name}` ({duration}s)\n> Target: `{target_raw or 'briefing'}`\n```\n{flag_str}\n```"
                }
                req = urllib.request.Request(
                    webhook_url,
                    data=json.dumps(msg).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "KRYPT/3.0"}
                )
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass

        return res


def solve(
    target: str = "",
    briefing: str = "",
    category: str = "auto",
    flag_format: str = "",
    event: str = "god-tier",
    timeout: int = 300,
    auto_submit: bool = True,
    on_progress: Optional[Callable[[str, Any], None]] = None,
) -> dict[str, Any]:
    """Top-level invocation for GodSolver."""
    gs = GodSolver(event=event, flag_format=flag_format, auto_submit=auto_submit, on_progress=on_progress)
    return gs.solve(target=target, briefing=briefing, category=category, flag_format=flag_format, timeout=timeout)
