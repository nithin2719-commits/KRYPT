#!/usr/bin/env python3
"""Local web backend for KRYPT (the ctf-solver GUI).

Binds to 127.0.0.1 only. Serves the themed single-page UI and exposes:
  GET  /                -> index.html
  POST /api/solve       -> {"target","description","ai"} -> report
  POST /api/upload?desc= -> raw file bytes (X-Filename) -> saved + report
  GET  /api/health      -> {"ok": true, "ollama": <model|null>}

The optional description/briefing is used to (a) derive the flag format, so the
sweep is precise, (b) get swept for flags itself, and (c) prime the AI assist.

Authorized CTF use only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # ~/ctf-solver
GUI = os.path.join(ROOT, "gui")
UPLOADS = os.path.join(GUI, "uploads")
sys.path.insert(0, ROOT)

from ctfsolver.__main__ import run_pipeline, to_markdown, WORKSPACE  # noqa: E402
from ctfsolver import ai, agents, categories, vault, export  # noqa: E402
from ctfsolver.flags import scan_text  # noqa: E402

HOST = "127.0.0.1"
PORT = int(os.environ.get("CTF_GUI_PORT", "8777"))
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
FMT_RE = re.compile(r"([A-Za-z0-9_]{2,20})\{[^}]{0,60}\}")
MAX_UPLOAD = 512 * 1024 * 1024

# CTF_FLAG_FORMAT is a process-global env var that solve() sets then restores.
# ThreadingHTTPServer handles requests concurrently, so serialise the
# format-sensitive section to stop overlapping solves clobbering each other.
_SOLVE_LOCK = threading.Lock()

# ---- live WATCH / auto-hunt (one watcher per server) ----------------------
_WATCH_LOCK = threading.Lock()
_WATCHER = None  # type: ignore

# ---- async hunt jobs (live progress tracking for GUI / TUI) ----------------
_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, dict] = {}
_MAX_JOBS = 40


def watch_start(dirs, deep=False, event="", interval=0.8) -> dict:
    """Start (or replace) the background folder watcher that auto-hunts flags in
    new/changed files. Only existing local directories are accepted."""
    from ctfsolver.watch import FlagWatcher
    global _WATCHER
    real, bad = [], []
    for d in dirs or []:
        p = os.path.abspath(os.path.expanduser((d or "").strip()))
        (real if p and os.path.isdir(p) else bad).append(p or d)
    if not real:
        return {"ok": False, "error": "no existing directory to watch",
                "rejected": bad}
    logdir = os.path.join(WORKSPACE, "watch")
    with _WATCH_LOCK:
        if _WATCHER:
            _WATCHER.stop()
        _WATCHER = FlagWatcher(real, deep=bool(deep), event=event or "",
                               interval=float(interval or 0.8), logdir=logdir)
        _WATCHER.start_thread()
        st = _WATCHER.status()
    st.update({"ok": True, "rejected": bad, "logpath": _WATCHER.logpath})
    return st


def watch_stop() -> dict:
    global _WATCHER
    with _WATCH_LOCK:
        if _WATCHER:
            _WATCHER.stop()
            st = _WATCHER.status()
            _WATCHER = None
            st["running"] = False
            return {"ok": True, **st}
    return {"ok": True, "running": False, "finds": [], "scanned": 0}


def watch_status() -> dict:
    with _WATCH_LOCK:
        if _WATCHER:
            return {"ok": True, **_WATCHER.status()}
    return {"ok": True, "running": False, "finds": [], "scanned": 0, "dirs": []}


# Phrases that mean the briefing is declaring the flag FORMAT (vs. just
# containing a wrapped-looking token that is really ciphertext to decode).
_FMT_HINT = re.compile(
    r"(?i)\b(flag\s*format|format\s*[:=]|flags?\s+(?:are|look|is|will|should)"
    r"|wrapped\s+in|submit|answer\s+format)\b")


def _derive_format(desc: str):
    """Pull a flag wrapper (e.g. picoCTF{...}) out of a briefing, but ONLY when
    the briefing is really declaring the flag format — not when it merely
    contains a wrapped-looking token that is actually the ciphertext to decode
    (e.g. 'decode this: synt{...}'). Mistaking ciphertext for the format makes
    the decoder match the raw input and skip the real decoded flag.

    Returns (format_regex, example_string) so the example can be excluded, or
    (None, None) when no format should be assumed."""
    desc = desc or ""
    m = FMT_RE.search(desc)
    if not m:
        return (None, None)
    wrapper, token = m.group(1), m.group(0)
    w = wrapper.lower()
    flaggy = w in ("flag", "ctf") or w.endswith("ctf") or wrapper.upper() in ("HTB", "KEY")
    # Derive a format only with a clear signal: an explicit "flag format" hint,
    # a flag-ish wrapper, or a placeholder body (FLAG{xxxx}, EVENT{...}).
    if _FMT_HINT.search(desc) or flaggy or _is_placeholder(token):
        return (re.escape(wrapper) + r"\{[^}]+\}", token)
    return (None, None)


# inner words that mean "the flag/password goes here", not an actual flag
_PLACEHOLDER_WORDS = {
    "password", "passwd", "pass", "flag", "the_flag", "theflag", "your_flag",
    "yourflag", "flag_here", "flaghere", "redacted", "input", "content",
    "something", "secret", "answer", "value", "text", "here",
}


def _is_placeholder(flag: str) -> bool:
    """A format example like myEvent{...}, FLAG{xxxx}, or bushbash{password} —
    not a real flag."""
    m = re.search(r"\{([^}]*)\}", flag)
    if not m:
        return False
    inner = m.group(1).strip()
    if inner in ("", "...", "…") or re.fullmatch(r"[.\s…xX*?_\-]+", inner):
        return True
    return inner.lower().strip("_- ") in _PLACEHOLDER_WORDS


def _aggregate(steps: list[dict]) -> list[dict]:
    seen: dict[str, dict] = {}
    for st in steps:
        for f in st.get("flags") or []:
            cur = seen.get(f["flag"])
            if not cur or f["confidence"] > cur["confidence"]:
                seen[f["flag"]] = {**f, "source": st["step"]}
    return sorted(seen.values(), key=lambda d: -d["confidence"])


def _clean(res: dict) -> dict:
    for st in res.get("steps", []):
        if st.get("output"):
            st["output"] = ANSI.sub("", st["output"])
    res["markdown"] = ANSI.sub("", to_markdown(res))
    return res


def _fileless(description: str, category: str) -> dict:
    """Common/no-file mode: the briefing itself is the challenge. Text triage +
    magic decode, PLUS it extracts any nc host:port / URL mentioned in the
    briefing and actually probes them."""
    from ctfsolver.detect import extract_targets
    from ctfsolver.triage import netcat as _nc, web as _web

    import hashlib
    steps = categories.text_triage(description) if description else []
    digest = hashlib.sha1((description or "").encode("utf-8", "replace")).hexdigest()[:8]
    workdir = os.path.join(WORKSPACE, "common-" + digest)
    os.makedirs(workdir, exist_ok=True)

    # OSINT: pull usernames/emails/domains/phones from the briefing and actually
    # run the installed OSINT tools (sherlock/maigret/holehe/theHarvester/...).
    if category == "osint" and description:
        from ctfsolver.triage import osint as _osint
        steps += _osint.triage(description, workdir)

    for kind, host, port in extract_targets(description)[:3]:
        if kind == "netcat":
            steps.append({"step": "target-found",
                          "summary": f"service in briefing: {host}:{port} — connecting",
                          "output": "", "flags": []})
            steps += _nc.triage(host, port, workdir)
        elif kind == "url":
            steps.append({"step": "target-found",
                          "summary": f"URL in briefing: {host} — recon",
                          "output": "", "flags": []})
            steps += _web.triage(host, workdir)

    return {"target": {"kind": "common", "subkind": category, "raw": description[:80],
                       "mime": ""}, "workdir": workdir, "steps": steps, "flags": []}


def _format_to_regex(fmt: str) -> str:
    """Turn a user-entered flag format into a search regex. Accepts a wrapper
    sample like 'POCTF{...}' or 'flag{}' (-> POCTF\\{[^}]+\\}), or, if it already
    looks like a regex, uses it verbatim."""
    fmt = (fmt or "").strip()
    if not fmt:
        return ""
    if any(c in fmt for c in "[]*\\") or "+}" in fmt:
        return fmt
    m = re.match(r"([A-Za-z0-9_]{1,24})\{", fmt)
    if m:
        return re.escape(m.group(1)) + r"\{[^}]+\}"
    return re.escape(fmt.rstrip("{} .")) + r"\{[^}]+\}"


def solve(target: str, description: str = "", use_ai: bool = False,
          category: str = "auto", event: str = "", engine: str = "triage",
          flag_format: str = "") -> dict:
    """Run the pipeline with an optional briefing driving format + AI context.
    With no target but a briefing, runs the common (no-file) text pipeline.
    An explicit `flag_format` (from the UI field) overrides everything.
    When `event` is set and a flag is found, auto-saves it to the Vault + writeup."""
    description = (description or "").strip()
    _SOLVE_LOCK.acquire()
    old_fmt = os.environ.get("CTF_FLAG_FORMAT")
    set_fmt = False
    example = None
    try:
        if flag_format and flag_format.strip():
            os.environ["CTF_FLAG_FORMAT"] = _format_to_regex(flag_format)
            set_fmt = True
            # exclude the literal format the operator typed (e.g. POCTF{...}) so
            # it can never be reported back as the captured flag.
            example = flag_format.strip()
        elif description and not old_fmt:
            fmt, example = _derive_format(description)
            if fmt:
                os.environ["CTF_FLAG_FORMAT"] = fmt
                set_fmt = True
        res = run_pipeline(target) if target else _fileless(description, category)
        if description and target:
            dfl = [f for f in scan_text(description)
                   if not _is_placeholder(f["flag"]) and f["flag"] != example]
            res["steps"].insert(0, {
                "step": "briefing",
                "summary": "operator-supplied context"
                           + ("; derived flag format" if set_fmt else ""),
                "output": description[:2000], "flags": dfl})
        # always map the domain arsenal, then aggregate flags
        res["steps"].append(categories.toolset_step(category))
        # strip the format-example and any placeholder from every step's flags
        for st in res["steps"]:
            if st.get("flags"):
                st["flags"] = [f for f in st["flags"]
                               if f["flag"] != example and not _is_placeholder(f["flag"])]
        res["flags"] = _aggregate(res["steps"])
        if description:
            res["briefing"] = description
        res["category"] = category
        res = _clean(res)
        if use_ai and ai.available():
            ctx = (f"BRIEFING:\n{description}\n\n" if description else "") + res["markdown"]
            res["ai"] = ai.ask(ctx)
        # auto-save the top flag to the active event (with a generated writeup)
        if event and event.strip() and res["flags"]:
            try:
                top = res["flags"][0]["flag"]
                res["saved"] = vault.add_solve(event.strip(), res, top, engine)
            except Exception as e:
                res["saved"] = {"error": str(e)}
        return res
    finally:
        if set_fmt:
            if old_fmt is not None:
                os.environ["CTF_FLAG_FORMAT"] = old_fmt
            else:
                os.environ.pop("CTF_FLAG_FORMAT", None)
        _SOLVE_LOCK.release()


def _scan_agent_output(ag: dict) -> list[dict]:
    """Flags in an agent's answer: named formats + an explicit FLAG: line."""
    if not ag.get("output"):
        return []
    afl = [f for f in scan_text(ag["output"]) if not _is_placeholder(f["flag"])]
    for line in ag["output"].splitlines():
        ln = line.strip()
        if ln.upper().startswith("FLAG:"):
            val = ln[5:].strip()
            if val and not _is_placeholder(val) and val not in [x["flag"] for x in afl]:
                afl.insert(0, {"flag": val, "kind": "agent", "confidence": 90})
    return afl


_AGY_HANDOFF_MSG = ("agy is hand-off by default: copy the command below and run "
                    "it in your own terminal (it auto-approves every tool). To let "
                    "KRYPT run it automatically, export KRYPT_AGY_YOLO=1. For safe "
                    "in-tool solving use CLAUDE·MCP.")


def _truthy(v) -> bool:
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _run_provider(provider: str, target: str, description: str, base_md: str,
                  workdir: str, category: str, flag_format: str) -> dict:
    """Run ONE AI provider against ALREADY-COMPUTED triage context and return an
    isolated result that touches no shared state — so several can run at once
    (this is what the parallel race in escalate() calls):
        {provider, ag, flags, step, usage?, handoff?}
    """
    subject = target or f"(no file) {description[:120]}"
    desc = (description or "").strip()
    out: dict = {"provider": provider}
    if provider == "api":
        from ctfsolver import ai_api
        r = ai_api.solve(target, desc, base_md, flag_format, category)
        note = ("" if r.get("output") else r.get("error", ""))
        ag = {"ok": r.get("ok", False), "provider": "api",
              "output": r.get("output", "") or note, "error": r.get("error", "")}
        u = r.get("usage") or {}
        out["usage"] = {"account": r.get("account"), "model": r.get("model"),
                        "input_tokens": u.get("input_tokens", 0),
                        "output_tokens": u.get("output_tokens", 0),
                        "cost_usd": r.get("cost_usd", 0)}
    elif provider == "agy":
        # agy has no read-only allowlist; auto-running it needs blanket
        # --dangerously-skip-permissions (which auto-approves its full offensive
        # arsenal: execute_command / metasploit / hydra / pacu / delete_file).
        # OFF by default — hand off the command; opt in with KRYPT_AGY_YOLO=1.
        if _truthy(os.environ.get("KRYPT_AGY_YOLO")):
            ag = agents.run("agy", subject, desc, base_md, workdir, category,
                            allow_skip=True)
        else:
            ag = {"ok": False, "provider": "agy", "output": "", "error": _AGY_HANDOFF_MSG}
    else:
        ag = agents.run(provider, subject, desc, base_md, workdir, category)
    afl = _scan_agent_output(ag)
    out["ag"] = ag
    out["flags"] = afl
    out["step"] = {
        "step": f"deep-agent({provider})",
        "summary": (f"captured {len(afl)} flag(s)" if afl
                    else ("agent ran; no flag in output" if ag.get("output")
                          else "agent did not return output")),
        "output": (ag.get("output") or ag.get("error", ""))[:8000],
        "flags": afl}
    if provider != "api":
        out["handoff"] = agents.command_for(provider, subject, desc, workdir, category)
    return out


def _merge_provider(res: dict, r: dict, event: str) -> dict:
    """Fold a provider result into res: append its step, set agent/usage/handoff,
    aggregate flags, and auto-save the top flag to the event when one was found."""
    res["agent"] = r["ag"]
    if "usage" in r:
        res["usage"] = r["usage"]
    if "handoff" in r:
        res["handoff"] = r["handoff"]
    res["steps"].append(r["step"])
    if r["flags"]:
        res["flags"] = _aggregate(res["steps"])
        if event and event.strip():
            try:
                res["saved"] = vault.add_solve(event.strip(), res,
                                               res["flags"][0]["flag"], r["provider"])
            except Exception:
                pass
    return res


def deep(target: str, description: str, provider: str,
         category: str = "auto", event: str = "", flag_format: str = "") -> dict:
    """Fast triage, then escalate to a single AI engine to try to capture the flag.

    provider 'api'  -> Anthropic API with vision (sees the challenge image).
    provider 'claude'/'agy' -> the local CLI agent (bounded, no skip-permissions).
    """
    res = solve(target, description, use_ai=False, category=category,
                event=event, engine=provider, flag_format=flag_format)
    r = _run_provider(provider, target, description, res.get("markdown", ""),
                      res["workdir"], category, flag_format)
    return _merge_provider(res, r, event)


def _race_label(p: str) -> str:
    return {"claude": "claude-mcp", "api": "claude-api"}.get(p, p)


def escalate(target: str, description: str, category: str = "auto",
             event: str = "", flag_format: str = "") -> dict:
    """'Every AI' mode with PARALLEL RACING. Free engines gate the paid ones:
    deterministic triage (instant) then the local GPU model (offline) run first
    and short-circuit on a flag — an easy challenge is solved for free and never
    calls an API. If both miss, the paid AI engines (CLAUDE·MCP, CLAUDE·API, and
    agy only under KRYPT_AGY_YOLO) are RACED in parallel and the first real flag
    wins; the engines that lose are left to finish in the background and ignored.
    agy is the hand-off command unless KRYPT_AGY_YOLO is set."""
    import concurrent.futures
    from ctfsolver import ai_api
    tried: list = []
    raced: list = []

    def done(res, by):
        res["escalation"] = {"tried": tried, "raced": raced, "solved_by": by}
        return res

    # 1. deterministic triage — fast and free
    res = solve(target, description, use_ai=False, category=category,
                event=event, engine="triage", flag_format=flag_format)
    tried.append("triage")
    if res.get("flags"):
        return done(res, "triage")

    # 2. LOCAL GPU model (offline, free) — only if triage missed
    if ai.available():
        res = solve(target, description, use_ai=True, category=category,
                    event=event, engine="local", flag_format=flag_format)
        tried.append("local")
        if res.get("flags"):
            return done(res, "local")

    # 3. PAID engines — RACE in parallel, first real flag wins
    base_md = res.get("markdown", "")
    workdir = res["workdir"]
    avail = agents.available()
    race = []
    if avail.get("claude"):
        race.append("claude")
    if ai_api.available():
        race.append("api")
    if _truthy(os.environ.get("KRYPT_AGY_YOLO")) and avail.get("agy"):
        race.append("agy")

    def runner(p):
        try:
            return _run_provider(p, target, description, base_md, workdir,
                                 category, flag_format)
        except Exception as e:
            return {"provider": p,
                    "ag": {"ok": False, "provider": p, "output": "",
                           "error": f"{type(e).__name__}: {e}"},
                    "flags": [],
                    "step": {"step": f"deep-agent({p})", "summary": "engine error",
                             "output": str(e), "flags": []}}

    winner, losers = None, []
    if race:
        tried += [_race_label(p) for p in race]
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=len(race))
        futs = {ex.submit(runner, p): p for p in race}
        try:
            for fut in concurrent.futures.as_completed(futs):
                r = fut.result()
                raced.append(r["provider"])
                if r["flags"] and winner is None:
                    winner = r
                    break
                losers.append(r)
        finally:
            ex.shutdown(wait=False)   # don't block on the engines that lost
        if winner:
            return done(_merge_provider(res, winner, event),
                        _race_label(winner["provider"]))
        for r in losers:            # nobody won: keep each engine's output visible
            _merge_provider(res, r, event)

    # 4. agy hand-off command (when it wasn't raced) so the operator can run it
    if "agy" not in race:
        _merge_provider(res, _run_provider("agy", target, description, base_md,
                                           workdir, category, flag_format), event)
        tried.append("agy")
    return done(res, "agy" if res.get("flags") else None)


def _safe_name(name: str) -> str:
    name = os.path.basename(name or "upload.bin")
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in name) or "upload.bin"


def _normalize_deep_result(res: dict, target: str, desc: str, category: str) -> dict:
    """Ensure every engine (god, swarm, specialist, deep) conforms to the GUI report schema."""
    if not isinstance(res, dict):
        return {"error": "invalid engine response"}
    if "target" not in res or not isinstance(res.get("target"), dict):
        res["target"] = {
            "kind": "url" if target.startswith(("http://", "https://")) else ("file" if target and os.path.isfile(target) else "common"),
            "subkind": res.get("category") or category,
            "raw": target or (desc[:80] if desc else ""),
            "mime": "",
            "workdir": res.get("workdir", ""),
        }
    if "flags" not in res:
        fl = res.get("flag")
        res["flags"] = [{"flag": fl, "confidence": 95, "kind": "apex", "source": res.get("engine", "apex")}] if fl else []
    if "steps" not in res:
        res["steps"] = [
            {"step": p, "summary": f"executed {p}", "output": "", "flags": []}
            for p in (res.get("phases_run") or [])
        ]
    if "markdown" not in res:
        try:
            res["markdown"] = ANSI.sub("", to_markdown(res))
        except Exception:
            res["markdown"] = ""
    return res


def _arsenal_info() -> dict:
    """Collect live registered plugin solvers, tool inventory, MCP, and doctor checks."""
    import importlib.util
    from ctfsolver import ai_api, doctor
    from ctfsolver.research import get_research_engine
    from ctfsolver.scoreboard import get_scoreboard_config
    from ctfsolver.solvers.registry import auto_discover, get_registry

    auto_discover()
    reg = get_registry()
    solvers = sorted(
        [
            {
                "name": s.name,
                "category": s.category,
                "priority": s.priority,
                "match_ext": list(s.match_ext),
                "description": s.description,
            }
            for s in reg.values()
        ],
        key=lambda x: (-x["priority"], x["name"]),
    )

    eng = get_research_engine()
    inventory = eng.inventory()

    tools_summary = []
    for cat, items in doctor.TOOLS.items():
        for spec, why in items:
            tools_summary.append({
                "category": cat,
                "name": spec.replace("|", " / "),
                "why": why,
                "ok": doctor._have(spec),
            })

    py_libs = []
    for mod, why in [("angr", "symbolic exec"), ("z3", "SMT solver"), ("pwn", "pwntools"),
                     ("Crypto", "pycryptodome"), ("gmpy2", "multiprecision math"), ("volatility3", "memory forensics")]:
        ok = False
        try:
            ok = eng._check_python_module(mod) if mod != "pwn" else importlib.util.find_spec(mod) is not None or eng._check_python_module(mod)
        except Exception:
            ok = False
        py_libs.append({"name": mod, "why": why, "ok": ok})

    rk = next((p for p in doctor.ROCKYOU if os.path.exists(p)), None)
    hex_ok = doctor._http_ok("http://127.0.0.1:8889/health", 0.5) or doctor._http_ok("http://127.0.0.1:8888/health", 0.5)
    ghidra_ok = bool(shutil.which("pyghidra-mcp") or os.path.exists(os.path.expanduser("~/tools/ghidra-mcp-env/bin/pyghidra-mcp")))

    from ctfsolver.mcp_hub import get_mcp_hub
    from ctfsolver.automation import get_automation_engine
    hub = get_mcp_hub()
    mcp_servers = hub.list_servers(check_health=False)
    auto_status = get_automation_engine().status()

    engines = agents.available()
    engines["api"] = ai_api.available()
    engines["ollama"] = ai.available()

    return {
        "ok": True,
        "version": "3.0",
        "solvers": solvers,
        "inventory": inventory,
        "tools": tools_summary,
        "py_libs": py_libs,
        "rockyou": rk,
        "mcp": {"hexstrike": hex_ok, "ghidra": ghidra_ok, "sdk": hub.sdk_available()},
        "mcp_servers": mcp_servers,
        "automation": auto_status,
        "engines": engines,
        "ollama_model": ai.default_model() if engines["ollama"] else None,
        "api_model": ai_api.DEFAULT_MODEL,
        "credits": ai_api.status(),
        "scoreboard": get_scoreboard_config(),
    }


def start_job(target: str, description: str, engine: str, category: str = "auto",
              event: str = "", flag_format: str = "") -> dict:
    """Launch an async hunt job and track live progress updates."""
    job_id = uuid.uuid4().hex[:12]
    job = {
        "id": job_id,
        "status": "running",
        "engine": engine,
        "stage": "init",
        "message": f"Starting {engine.upper()} hunt...",
        "logs": [],
        "started_at": time.time(),
        "elapsed": 0.0,
        "result": None,
        "error": "",
    }
    with _JOBS_LOCK:
        if len(_JOBS) >= _MAX_JOBS:
            oldest = sorted(_JOBS.items(), key=lambda kv: kv[1].get("started_at", 0))[:len(_JOBS) - _MAX_JOBS + 1]
            for k, _v in oldest:
                _JOBS.pop(k, None)
        _JOBS[job_id] = job

    def on_progress(stage: str, info: dict) -> None:
        with _JOBS_LOCK:
            j = _JOBS.get(job_id)
            if not j:
                return
            j["stage"] = str(stage).lower()
            j["message"] = str((info or {}).get("message") or stage)
            j["elapsed"] = round(time.time() - j["started_at"], 2)
            j["logs"].append({"stage": j["stage"], "message": j["message"], "elapsed": j["elapsed"]})
            if len(j["logs"]) > 60:
                j["logs"] = j["logs"][-60:]

    def runner() -> None:
        try:
            eng = (engine or "all").lower()
            if eng in ("off", "triage", "local"):
                on_progress("triage", {"message": "Running deterministic triage pipeline..."})
                res = solve(target, description, eng == "local", category, event,
                            "local" if eng == "local" else "triage", flag_format)
            elif eng == "god":
                from ctfsolver.god import GodSolver
                from ctfsolver.scoreboard import get_scoreboard_config
                auto_sub = bool(get_scoreboard_config().get("auto_submit", False))
                res = GodSolver(event=event or "god-tier", flag_format=flag_format,
                                auto_submit=auto_sub, on_progress=on_progress).solve(
                    target=target, briefing=description, category=category, flag_format=flag_format
                )
            elif eng == "swarm":
                on_progress("swarm", {"message": "Coordinating domain specialists & blackboard..."})
                from ctfsolver.swarm import get_swarm
                res = get_swarm(event, flag_format).solve(target, description, category, flag_format)
            elif eng in ("pwn", "rev", "crypto", "web", "forensics", "osint"):
                on_progress("specialist", {"message": f"Engaging {eng.upper()} specialist..."})
                from ctfsolver.specialists import get_specialist
                res = get_specialist(eng).solve(target, description, "", "", "all", flag_format)
            elif eng == "all":
                on_progress("triage", {"message": "Running triage + local GPU + parallel AI race..."})
                res = escalate(target, description, category, event, flag_format)
            else:
                on_progress("agent", {"message": f"Escalating to {eng.upper()} engine..."})
                res = deep(target, description, eng, category, event, flag_format)

            res = _normalize_deep_result(res, target, description, category)
            with _JOBS_LOCK:
                j = _JOBS.get(job_id)
                if j:
                    j["status"] = "done"
                    j["elapsed"] = round(time.time() - j["started_at"], 2)
                    j["result"] = res
                    j["stage"] = "complete"
                    j["message"] = f"Finished in {j['elapsed']}s"
        except Exception as e:
            with _JOBS_LOCK:
                j = _JOBS.get(job_id)
                if j:
                    j["status"] = "error"
                    j["elapsed"] = round(time.time() - j["started_at"], 2)
                    j["error"] = f"{type(e).__name__}: {e}"
                    j["stage"] = "error"
                    j["message"] = j["error"]

    t = threading.Thread(target=runner, name=f"krypt-job-{job_id}", daemon=True)
    t.start()
    return {"ok": True, "job_id": job_id}


def get_job(job_id: str) -> dict | None:
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        if not j:
            return None
        out = dict(j)
        if out["status"] == "running":
            out["elapsed"] = round(time.time() - out["started_at"], 2)
        return out


# ---- GOD MODE campaign (autonomous full-board solver) ----------------------
# One campaign at a time; live state is polled by the GUI. The Campaign engine
# enforces the hard no-hints fair-play rule itself (ctfsolver/policy.py) — the
# GUI just drives it and renders progress.
_CAMPAIGN_LOCK = threading.Lock()
_CAMPAIGN: dict = {
    "active": False, "phase": "idle", "user": "", "url": "", "error": "",
    "totals": {"total": 0, "pending": 0, "solved": 0, "flags_found": 0,
               "points": 0, "already_solved": 0},
    "challenges": {}, "order": [], "started_at": 0.0, "summary": None,
}


def _recompute_campaign_totals() -> None:
    """Recount solved / flags / points from the live challenge map (lock held)."""
    chs = list(_CAMPAIGN["challenges"].values())
    solved = [c for c in chs if c.get("status") == "solved"]
    found = [c for c in chs if c.get("status") in ("solved", "flag_found")]
    _CAMPAIGN["totals"]["solved"] = len(solved)
    _CAMPAIGN["totals"]["flags_found"] = len(found)
    _CAMPAIGN["totals"]["points"] = sum(c.get("value", 0) for c in solved)


def campaign_status() -> dict:
    with _CAMPAIGN_LOCK:
        c = _CAMPAIGN
        challs = [c["challenges"][cid] for cid in c["order"] if cid in c["challenges"]]
        return {
            "ok": True, "active": c["active"], "phase": c["phase"],
            "user": c["user"], "url": c["url"], "error": c["error"],
            "totals": dict(c["totals"]), "challenges": challs,
            "elapsed": round(time.time() - c["started_at"], 1) if c["started_at"] else 0,
            "summary": c["summary"],
        }


def campaign_start(params: dict) -> dict:
    """Launch an autonomous campaign in the background. Fair play is enforced by
    the Campaign engine; this only wires progress into _CAMPAIGN for the GUI."""
    from ctfsolver.campaign import Campaign
    url = (params.get("url") or "").strip()
    if not url:
        return {"ok": False, "error": "scoreboard URL required"}
    with _CAMPAIGN_LOCK:
        if _CAMPAIGN["active"]:
            return {"ok": False, "error": "a campaign is already running"}
        _CAMPAIGN.update({
            "active": True, "phase": "auth", "user": "", "url": url, "error": "",
            "totals": {"total": 0, "pending": 0, "solved": 0, "flags_found": 0,
                       "points": 0, "already_solved": 0},
            "challenges": {}, "order": [], "started_at": time.time(), "summary": None,
        })

    login = (params.get("login") or "").strip()
    username, password = "", ""
    if login:
        username, password = login.split(":", 1) if ":" in login else ("", login)

    def on_progress(kind: str, payload) -> None:
        with _CAMPAIGN_LOCK:
            c = _CAMPAIGN
            if kind == "start":
                c["phase"] = "running"
                c["user"] = (payload or {}).get("user", "?")
                c["url"] = (payload or {}).get("url", c["url"])
            elif kind == "enumerated":
                c["totals"].update({
                    "total": payload.get("total", 0),
                    "pending": payload.get("pending", 0),
                    "already_solved": payload.get("already_solved", 0),
                })
            elif kind == "challenge_start":
                cid = str(payload.get("id"))
                if cid not in c["challenges"]:
                    c["order"].append(cid)
                c["challenges"][cid] = {
                    "id": cid, "name": payload.get("name", "?"),
                    "category": payload.get("category", "misc"),
                    "value": payload.get("value", 0), "status": "solving", "flag": ""}
            elif kind == "challenge_done":
                cid = str(payload.get("id"))
                ch = c["challenges"].get(cid, {"id": cid})
                ch.update({
                    "name": payload.get("name", ch.get("name", "?")),
                    "category": payload.get("category", ch.get("category", "misc")),
                    "value": payload.get("value", ch.get("value", 0)),
                    "status": payload.get("status", "unsolved"),
                    "flag": payload.get("flag", "")})
                c["challenges"][cid] = ch
                if cid not in c["order"]:
                    c["order"].append(cid)
                _recompute_campaign_totals()
            elif kind == "done":
                c["phase"] = "done"
                c["active"] = False
                c["summary"] = payload
                c["totals"]["solved"] = payload.get("solved", c["totals"]["solved"])
                c["totals"]["points"] = payload.get("points_scored", c["totals"]["points"])
                c["totals"]["flags_found"] = payload.get("flags_found", c["totals"]["flags_found"])

    def runner() -> None:
        try:
            camp = Campaign(
                url, platform=params.get("platform", "ctfd"),
                token=(params.get("token") or "").strip(),
                username=username, password=password,
                concurrency=int(params.get("concurrency") or 3),
                strategy=params.get("strategy", "easy-first"),
                flag_format=(params.get("flag_format") or params.get("fmt") or ""),
                event=(params.get("event") or ""),
                auto_submit=not bool(params.get("no_submit", False)),
                categories=([params["category"]] if params.get("category") not in (None, "", "auto") else None),
                on_progress=on_progress)
            summary = camp.run(limit=int(params.get("limit") or 0))
            if not summary.get("ok"):
                with _CAMPAIGN_LOCK:
                    _CAMPAIGN["phase"] = "error"
                    _CAMPAIGN["error"] = summary.get("error", "campaign failed")
                    _CAMPAIGN["active"] = False
        except Exception as e:  # noqa: BLE001
            with _CAMPAIGN_LOCK:
                _CAMPAIGN["phase"] = "error"
                _CAMPAIGN["error"] = f"{type(e).__name__}: {e}"
                _CAMPAIGN["active"] = False

    threading.Thread(target=runner, name="krypt-campaign", daemon=True).start()
    return {"ok": True, "started": True}


class Handler(BaseHTTPRequestHandler):
    server_version = "krypt/3.0"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", nocache=False):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, default=str).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if nocache:
            self.send_header("Cache-Control", "no-store, must-revalidate")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        q = parse_qs(parsed.query)
        if path in ("/", "/index.html"):
            try:
                with open(os.path.join(GUI, "index.html"), "rb") as fh:
                    self._send(200, fh.read().decode(), "text/html; charset=utf-8",
                               nocache=True)
            except OSError:
                self._send(500, {"error": "index.html missing"})
        elif path == "/api/health":
            model = ai.default_model() if ai.available() else None
            from ctfsolver import ai_api
            from ctfsolver.scoreboard import get_scoreboard_config
            from ctfsolver.solvers.registry import auto_discover, get_registry
            auto_discover()
            engines = agents.available()
            engines["api"] = ai_api.available()
            evs = vault.list_events().get("events", [])
            vcount = sum(len(e.get("solves", [])) for e in evs)
            self._send(200, {
                "ok": True,
                "version": "3.0",
                "ollama": model,
                "engines": engines,
                "api_model": ai_api.DEFAULT_MODEL,
                "credits": ai_api.status(),
                "solvers_count": len(get_registry()),
                "vault_count": vcount,
                "scoreboard": get_scoreboard_config(),
            })
        elif path == "/api/arsenal":
            self._send(200, _arsenal_info())
        elif path == "/api/mcp/status":
            from ctfsolver.mcp_hub import get_mcp_hub
            hub = get_mcp_hub()
            check = q.get("check", ["0"])[0] == "1"
            self._send(200, {"ok": True, "sdk_available": hub.sdk_available(), "servers": hub.list_servers(check_health=check)})
        elif path == "/api/mcp/tools":
            from ctfsolver.mcp_hub import get_mcp_hub
            srv = q.get("server", [""])[0]
            if not srv:
                return self._send(400, {"error": "server query param required"})
            self._send(200, get_mcp_hub().list_tools(srv))
        elif path == "/api/triggers":
            from ctfsolver.automation import get_automation_engine
            self._send(200, {"ok": True, **get_automation_engine().status()})
        elif path == "/api/jobs/status":
            jid = q.get("id", [""])[0]
            j = get_job(jid)
            if not j:
                return self._send(404, {"error": "job not found"})
            self._send(200, j)
        elif path == "/api/usage":
            from ctfsolver import ai_api
            self._send(200, ai_api.status())
        elif path == "/api/watch/status":
            self._send(200, watch_status())
        elif path == "/api/events":
            self._send(200, vault.list_events())
        elif path == "/api/worker/status":
            from ctfsolver.worker import get_worker
            self._send(200, get_worker().status())
        elif path == "/api/worker/queue":
            from ctfsolver.worker import get_worker
            w = get_worker()
            self._send(200, {"ok": True, "queue": w.get_queue(), "completed": w.get_completed(), "status": w.status()})
        elif path == "/api/worker/task":
            from ctfsolver.worker import get_worker
            tid = q.get("id", [""])[0]
            w = get_worker()
            task_obj = next((t for t in w._queue + w._completed if t.id == tid), None)
            if not task_obj:
                return self._send(404, {"error": "task not found"})
            d = task_obj.to_dict()
            d["report_md"] = task_obj.report_md
            self._send(200, {"ok": True, "task": d})
        elif path == "/api/scoreboard/status":
            from ctfsolver.scoreboard import get_scoreboard_config, get_scoreboard
            cfg = get_scoreboard_config()
            conn = get_scoreboard().test_connection() if cfg.get("url") else {"ok": False, "error": "Not configured"}
            self._send(200, {"config": cfg, "connection": conn})
        elif path == "/api/writeup":
            sid = q.get("id", [""])[0]
            self._send(200, {"id": sid, "writeup": vault.get_writeup(sid)})
        elif path == "/api/brain/status":
            from ctfsolver import brain
            self._send(200, {"ok": True, **brain.get_brain().status()})
        elif path == "/api/campaign/status":
            self._send(200, campaign_status())
        elif path == "/api/writeups":
            evs = vault.list_events().get("events", [])
            items = []
            for e in evs:
                for s in e.get("solves", []):
                    items.append({"id": s.get("id"), "flag": s.get("flag"),
                                  "category": s.get("category"), "engine": s.get("engine"),
                                  "event": e.get("name"), "ts": s.get("ts")})
            self._send(200, {"ok": True, "events": evs, "writeups": items})
        elif path.startswith("/api/writeups/"):
            sid = path.rsplit("/", 1)[-1]
            self._send(200, {"id": sid, "writeup": vault.get_writeup(sid)})
        elif path in ("/api/export", "/api/export_event"):
            wid = q.get("id", [""])[0]
            fmt = q.get("fmt", ["md"])[0]
            if path == "/api/export":
                md, name = vault.get_writeup(wid), "writeup-" + wid
            else:
                ename, md = vault.event_writeup(wid)
                name = vault._slug(ename) + "-writeups" if ename else "event"
            if not md:
                return self._send(404, {"error": "nothing to export"})
            self._send_download(md, name, fmt)
        else:
            self._send(404, {"error": "not found"})

    def _send_download(self, md: str, name: str, fmt: str):
        if fmt == "pdf":
            out = os.path.join(WORKSPACE, name + ".pdf")
            if export.md_to_pdf(md, out, name):
                with open(out, "rb") as fh:
                    data = fh.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f'attachment; filename="{name}.pdf"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            fmt = "md"  # fall back to markdown if no browser for PDF
        data = md.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/markdown; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{name}.md"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length", "0"))
        return b"" if n > MAX_UPLOAD else self.rfile.read(n)

    def _stream_to_file(self, dest: str) -> int:
        """Stream the request body straight to disk in chunks instead of buffering
        it all in RAM, so large forensics artifacts (memory dumps, pcaps, disk
        images) upload reliably without risking an out-of-memory kill. Returns
        bytes written, or -1 if the body is empty or over MAX_UPLOAD."""
        n = int(self.headers.get("Content-Length", "0"))
        if n <= 0 or n > MAX_UPLOAD:
            return -1
        remaining, written = n, 0
        with open(dest, "wb") as fh:
            while remaining > 0:
                chunk = self.rfile.read(min(1 << 20, remaining))
                if not chunk:
                    break
                fh.write(chunk)
                written += len(chunk)
                remaining -= len(chunk)
        return written

    def do_POST(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            q = parse_qs(parsed.query)
            if path == "/api/solve":
                data = json.loads(self._read_body() or b"{}")
                target = (data.get("target") or "").strip()
                desc = data.get("description", "")
                if not target and not desc.strip():
                    return self._send(400, {"error": "give a target or a briefing"})
                return self._send(200, solve(target, desc, bool(data.get("ai")),
                                             data.get("category", "auto"),
                                             data.get("event", ""),
                                             "local" if data.get("ai") else "triage",
                                             data.get("flag_format", "")))
            if path == "/api/upload":
                os.makedirs(UPLOADS, exist_ok=True)
                fname = _safe_name(self.headers.get("X-Filename", "upload.bin"))
                dest = os.path.join(UPLOADS, fname)
                if self._stream_to_file(dest) <= 0:
                    return self._send(400, {"error": "empty or too-large upload"})
                if q.get("stage_only", ["0"])[0] == "1":
                    return self._send(200, {"ok": True, "path": dest, "filename": fname})
                desc = q.get("desc", [""])[0]
                cat = q.get("category", ["auto"])[0]
                ev = q.get("event", [""])[0]
                fmt = q.get("flag_format", [""])[0]
                ai_on = self.headers.get("X-Ai") == "1"
                return self._send(200, solve(dest, desc, ai_on, cat, ev,
                                             "local" if ai_on else "triage", fmt))
            if path == "/api/campaign/start":
                data = json.loads(self._read_body() or b"{}")
                return self._send(200, campaign_start(data))
            if path == "/api/jobs/start":
                data = json.loads(self._read_body() or b"{}")
                target = (data.get("target") or "").strip()
                desc = data.get("description", "")
                engine = (data.get("engine") or data.get("provider") or "all").strip()
                if not target and not desc.strip():
                    return self._send(400, {"error": "give a target or a briefing"})
                return self._send(200, start_job(
                    target, desc, engine,
                    data.get("category", "auto"),
                    data.get("event", ""),
                    data.get("flag_format", ""),
                ))
            if path == "/api/deep":
                data = json.loads(self._read_body() or b"{}")
                target = (data.get("target") or "").strip()
                desc = data.get("description", "")
                provider = data.get("provider") or "claude"
                if not target and not desc.strip():
                    return self._send(400, {"error": "give a target or a briefing"})
                cat = data.get("category", "auto")
                ev = data.get("event", "")
                fmt = data.get("flag_format", "")
                if provider == "god":
                    from ctfsolver.god import GodSolver
                    from ctfsolver.scoreboard import get_scoreboard_config
                    auto_sub = bool(data.get("auto_submit", get_scoreboard_config().get("auto_submit", False)))
                    res = GodSolver(event=ev or "god-tier", flag_format=fmt, auto_submit=auto_sub).solve(
                        target, desc, cat, fmt
                    )
                    return self._send(200, _normalize_deep_result(res, target, desc, cat))
                if provider == "swarm":
                    from ctfsolver.swarm import get_swarm
                    res = get_swarm(ev, fmt).solve(target, desc, cat, fmt)
                    return self._send(200, _normalize_deep_result(res, target, desc, cat))
                if provider in ("pwn", "rev", "crypto", "web", "forensics", "osint"):
                    from ctfsolver.specialists import get_specialist
                    res = get_specialist(provider).solve(target, desc, "", "", "all", fmt)
                    return self._send(200, _normalize_deep_result(res, target, desc, cat))
                if provider == "all":
                    return self._send(200, escalate(target, desc, cat, ev, fmt))
                return self._send(200, deep(target, desc, provider, cat, ev, fmt))
            if path == "/api/watch/start":
                data = json.loads(self._read_body() or b"{}")
                dirs = data.get("dirs") or ([data["dir"]] if data.get("dir") else [])
                return self._send(200, watch_start(dirs, data.get("deep", False),
                                                   data.get("event", ""),
                                                   data.get("interval", 0.8)))
            if path == "/api/watch/stop":
                return self._send(200, watch_stop())
            if path == "/api/event/delete":
                data = json.loads(self._read_body() or b"{}")
                ok = vault.delete_event(data.get("event_id", ""))
                return self._send(200, {"ok": ok})
            if path == "/api/plan":
                from ctfsolver.planner import build_plan
                data = json.loads(self._read_body() or b"{}")
                plan = build_plan(
                    target=(data.get("target") or "").strip(),
                    briefing=data.get("description", ""),
                    category=data.get("category", "auto"),
                    flag_format=data.get("flag_format", ""),
                    allow_active=bool(data.get("allow_active", False)),
                )
                return self._send(200, {"ok": True, **plan.to_dict()})
            if path == "/api/jobs/cancel":
                data = json.loads(self._read_body() or b"{}")
                jid = data.get("job_id", "")
                with _JOBS_LOCK:
                    j = _JOBS.get(jid)
                    if not j:
                        return self._send(404, {"error": "job not found"})
                    if j["status"] == "running":
                        j["status"] = "cancelled"
                        j["stage"] = "cancelled"
                        j["message"] = "Cancelled by user"
                return self._send(200, {"ok": True, "job_id": jid})
            if path == "/api/worker/start":
                from ctfsolver.worker import get_worker
                data = json.loads(self._read_body() or b"{}")
                w = get_worker(data.get("event", "default"))
                if data.get("event"):
                    w.event = data["event"]
                if data.get("inbox"):
                    w.inbox_dirs = [os.path.abspath(os.path.expanduser(d)) for d in data["inbox"]]
                if "auto_submit" in data:
                    w.auto_submit = bool(data["auto_submit"])
                if data.get("engine"):
                    w.escalate_engine = data["engine"]
                if data.get("strategy") in ("fifo", "easy-first", "high-points"):
                    w.strategy = data["strategy"]
                if "flag_format" in data:
                    w.flag_format = data.get("flag_format") or ""
                if "concurrency" in data:
                    w.concurrency = max(1, min(4, int(data["concurrency"] or 1)))
                if "max_retries" in data:
                    w.max_retries = max(0, int(data["max_retries"] or 0))
                if "dry_run" in data:
                    w.dry_run = bool(data["dry_run"])
                if "sync_interval_sec" in data:
                    w.sync_interval_sec = max(0.0, float(data["sync_interval_sec"] or 0.0))
                w.start()
                return self._send(200, w.status())
            if path == "/api/worker/config":
                from ctfsolver.worker import get_worker
                data = json.loads(self._read_body() or b"{}")
                w = get_worker(data.get("event", "default"))
                if data.get("event"):
                    w.event = data["event"]
                if "auto_submit" in data:
                    w.auto_submit = bool(data["auto_submit"])
                if data.get("engine"):
                    w.escalate_engine = data["engine"]
                if data.get("strategy") in ("fifo", "easy-first", "high-points"):
                    w.strategy = data["strategy"]
                if "flag_format" in data:
                    w.flag_format = data.get("flag_format") or ""
                if "concurrency" in data:
                    w.concurrency = max(1, min(4, int(data["concurrency"] or 1)))
                if "max_retries" in data:
                    w.max_retries = max(0, int(data["max_retries"] or 0))
                if "dry_run" in data:
                    w.dry_run = bool(data["dry_run"])
                if "sync_interval_sec" in data:
                    w.sync_interval_sec = max(0.0, float(data["sync_interval_sec"] or 0.0))
                return self._send(200, w.status())
            if path == "/api/worker/stop":
                from ctfsolver.worker import get_worker
                w = get_worker()
                w.stop()
                return self._send(200, w.status())
            if path == "/api/worker/enqueue":
                from ctfsolver.worker import get_worker
                data = json.loads(self._read_body() or b"{}")
                w = get_worker(data.get("event", "default"))
                t = w.enqueue(
                    target=data.get("target", ""),
                    name=data.get("name", ""),
                    category=data.get("category", "auto"),
                    briefing=data.get("briefing", ""),
                    points=int(data.get("points") or 0),
                    challenge_id=str(data.get("challenge_id") or ""),
                )
                return self._send(200, {"ok": True, "task": t.to_dict()})
            if path == "/api/worker/clear":
                from ctfsolver.worker import get_worker
                w = get_worker()
                w.clear_queue()
                return self._send(200, {"ok": True})
            if path == "/api/scoreboard/connect":
                from ctfsolver.scoreboard import Scoreboard, save_scoreboard_config
                data = json.loads(self._read_body() or b"{}")
                platform = data.get("platform", "ctfd")
                url = data.get("url", "")
                token = data.get("token", "")
                sb = Scoreboard(url=url, token=token, platform=platform)
                conn = sb.test_connection()
                if conn.get("ok"):
                    save_scoreboard_config(platform=platform, url=url, token=token, auto_submit=data.get("auto_submit", True))
                return self._send(200, conn)
            if path == "/api/scoreboard/disconnect":
                from ctfsolver.scoreboard import _read_cfg, _write_cfg
                cfg = _read_cfg()
                cfg.pop("scoreboard", None)
                _write_cfg(cfg)
                return self._send(200, {"ok": True})
            if path == "/api/scoreboard/sync":
                from ctfsolver.worker import get_worker
                data = json.loads(self._read_body() or b"{}")
                w = get_worker(data.get("event", "default"))
                res = w.sync_scoreboard(categories=data.get("categories"))
                return self._send(200, res)
            if path == "/api/scoreboard/submit":
                from ctfsolver.scoreboard import get_scoreboard
                data = json.loads(self._read_body() or b"{}")
                sb = get_scoreboard()
                res = sb.submit_flag(flag=data.get("flag", ""), challenge_id=data.get("challenge_id", ""))
                return self._send(200, res)
            self._send(404, {"error": "not found"})
        except Exception as e:
            self._send(500, {"error": f"{type(e).__name__}: {e}"})


def main():
    os.makedirs(UPLOADS, exist_ok=True)
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"KRYPT on http://{HOST}:{PORT}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
