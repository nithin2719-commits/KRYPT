"""KRYPT Active CTF Worker Engine.

An autonomous worker daemon and task runner that actively:
  1. Ingests challenges from local inbox directories, drop folders, or CTFd/rCTF scoreboards.
  2. Executes an iterative multi-tier solving loop:
       Tier 1: Instant Triage & Recursive Magic BFS Decoders (b64/hex/rot/affine/bacon/etc.)
       Tier 2: Domain-Specific Heuristic Solvers (angr symbolic execution, RSA attacks,
               hash cracking, pcap carving, EOF stego, ret2win exploit scaffold)
       Tier 3: Autonomous AI Agent Escalation (HexStrike AI MCP + Ghidra MCP via Claude/AGY)
  3. Verifies flag candidate formats, rejects placeholders, and prevents false positives.
  4. Automatically submits verified flags to the scoreboard (CTFd / rCTF / generic) and tracks points.
  5. Automatically writes comprehensive Vault writeups (Markdown & KRYPT-branded PDF).
  6. Emits live progress events for terminal dashboards and web GUI polling.
"""
from __future__ import annotations

import datetime as dt
import glob
import json
import os
import re
import shutil
import sys
import threading
import time
import uuid
import zipfile
from typing import Any, Callable, Dict, List, Optional, Set

from . import flags as flagmod
from .detect import classify
from .runner import have, run as tool_run
from .scoreboard import Scoreboard, get_scoreboard, get_scoreboard_config
from .vault import add_solve, ensure_event

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.join(ROOT, "workspace")
QUEUE_FILE = os.path.join(WORKSPACE, "worker_queue.json")
STATS_FILE = os.path.join(WORKSPACE, "worker_stats.json")
SOLVERS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "solvers")

_TOOLS_PYTHON = os.path.expanduser("~/Tools/venv/bin/python3")
PYTHON_BIN = _TOOLS_PYTHON if (os.path.exists(_TOOLS_PYTHON) and os.access(_TOOLS_PYTHON, os.X_OK)) else (sys.executable or "python3")


class CTFTask:
    """Represents a discrete CTF challenge to be solved by the worker."""

    def __init__(
        self,
        target: str = "",
        name: str = "",
        category: str = "auto",
        briefing: str = "",
        points: int = 0,
        challenge_id: str = "",
        event: str = "default",
        flag_format: str = "",
        files: Optional[List[str]] = None,
        task_id: str = "",
    ):
        self.id = task_id or f"task-{uuid.uuid4().hex[:8]}"
        self.name = name or os.path.basename(target.rstrip("/")) or "Challenge"
        self.category = (category or "auto").lower()
        self.target = target
        self.briefing = (briefing or "").strip()
        self.points = int(points or 0)
        self.challenge_id = str(challenge_id or "").strip()
        self.event = (event or "default").strip()
        self.flag_format = (flag_format or "").strip()
        self.files = list(files or [])
        if target and os.path.isfile(target) and target not in self.files:
            self.files.append(target)

        self.status = "pending"  # pending, triage, solving, escalating, submitting, solved, failed
        self.flags: List[dict] = []
        self.solved_flag: str = ""
        self.solved_by: str = ""
        self.submission_verdict: dict = {}
        self.created_at = time.time()
        self.started_at: Optional[float] = None
        self.finished_at: Optional[float] = None
        self.duration_sec: float = 0.0
        self.error: str = ""
        self.stages_run: List[str] = []
        self.report_md: str = ""
        self.workdir: str = os.path.join(WORKSPACE, "tasks", self.id)
        self.retry_count: int = 0
        self.max_retries: int = 1
        self.next_retry_at: float = 0.0
        self.execution_log: List[dict] = []

    def add_log(self, stage: str, message: str, level: str = "info") -> None:
        entry = {
            "ts": dt.datetime.now().isoformat(timespec="seconds"),
            "stage": stage,
            "level": level,
            "message": message,
        }
        self.execution_log.append(entry)
        if len(self.execution_log) > 200:
            self.execution_log = self.execution_log[-200:]
        try:
            os.makedirs(self.workdir, exist_ok=True)
            with open(os.path.join(self.workdir, "execution.log"), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
        except OSError:
            pass

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "target": self.target,
            "briefing": self.briefing,
            "points": self.points,
            "challenge_id": self.challenge_id,
            "event": self.event,
            "flag_format": self.flag_format,
            "files": self.files,
            "status": self.status,
            "flags": self.flags,
            "solved_flag": self.solved_flag,
            "solved_by": self.solved_by,
            "submission_verdict": self.submission_verdict,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": self.duration_sec,
            "error": self.error,
            "stages_run": self.stages_run,
            "workdir": self.workdir,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "next_retry_at": self.next_retry_at,
            "execution_log": self.execution_log[-40:],
        }

    @classmethod
    def from_dict(cls, data: dict) -> CTFTask:
        t = cls(
            target=data.get("target", ""),
            name=data.get("name", ""),
            category=data.get("category", "auto"),
            briefing=data.get("briefing", ""),
            points=data.get("points", 0),
            challenge_id=data.get("challenge_id", ""),
            event=data.get("event", "default"),
            flag_format=data.get("flag_format", ""),
            files=data.get("files", []),
            task_id=data.get("id", ""),
        )
        t.status = data.get("status", "pending")
        t.flags = data.get("flags", [])
        t.solved_flag = data.get("solved_flag", "")
        t.solved_by = data.get("solved_by", "")
        t.submission_verdict = data.get("submission_verdict", {})
        t.created_at = data.get("created_at", time.time())
        t.started_at = data.get("started_at")
        t.finished_at = data.get("finished_at")
        t.duration_sec = data.get("duration_sec", 0.0)
        t.error = data.get("error", "")
        t.stages_run = data.get("stages_run", [])
        t.workdir = data.get("workdir", os.path.join(WORKSPACE, "tasks", t.id))
        t.retry_count = int(data.get("retry_count", 0) or 0)
        t.max_retries = int(data.get("max_retries", 1) or 1)
        t.next_retry_at = float(data.get("next_retry_at", 0.0) or 0.0)
        t.execution_log = list(data.get("execution_log") or [])
        return t


class CTFWorker:
    """Active CTF Worker solving daemon."""

    def __init__(
        self,
        event: str = "default",
        inbox_dirs: Optional[List[str]] = None,
        scoreboard: Optional[Scoreboard] = None,
        auto_submit: bool = True,
        escalate_engine: str = "all",
        flag_format: str = "",
        poll_interval: float = 1.0,
        on_event: Optional[Callable[[str, Any], None]] = None,
        workdir: Optional[str] = None,
        strategy: str = "fifo",
        concurrency: int = 1,
        max_retries: int = 1,
        retry_backoff_sec: float = 2.0,
        dry_run: bool = False,
        allow_mcp: bool = True,
        allow_active: bool = False,
        min_submit_confidence: int = 85,
        sync_interval_sec: float = 0.0,
    ):
        self.event = event or "default"
        self.strategy = strategy or "fifo"
        self.workdir = os.path.abspath(workdir) if workdir else WORKSPACE
        self.queue_file = os.path.join(self.workdir, "worker_queue.json")
        self.completed_file = os.path.join(self.workdir, "worker_completed.json")
        self.stats_file = os.path.join(self.workdir, "worker_stats.json")
        self.tasks_dir = os.path.join(self.workdir, "tasks")

        self.inbox_dirs = [os.path.abspath(os.path.expanduser(d)) for d in (inbox_dirs or [os.path.join(self.workdir, "inbox")])]
        self.scoreboard = scoreboard or get_scoreboard()
        self.auto_submit = auto_submit
        self.escalate_engine = escalate_engine or "all"
        self.flag_format = flag_format or os.environ.get("CTF_FLAG_FORMAT", "")
        self.poll_interval = max(0.2, float(poll_interval))
        self.on_event = on_event

        self.concurrency = max(1, min(4, int(concurrency or 1)))
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff_sec = max(0.01, float(retry_backoff_sec))
        self.dry_run = bool(dry_run)
        self.allow_mcp = bool(allow_mcp)
        self.allow_active = bool(allow_active)
        self.min_submit_confidence = max(0, min(100, int(min_submit_confidence)))
        self.sync_interval_sec = max(0.0, float(sync_interval_sec))
        self._last_sync_at = 0.0

        self._queue: List[CTFTask] = []
        self._completed: List[CTFTask] = []
        self._current_task: Optional[CTFTask] = None
        self._active_tasks: Dict[str, CTFTask] = {}
        self._seen_inbox_files: Set[str] = set()

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self.state = "idle"  # idle, running, solving, stopped
        self.total_points = 0
        self.solves_count = 0
        self.fails_count = 0

        # Ensure directories exist
        for d in self.inbox_dirs:
            os.makedirs(d, exist_ok=True)
        os.makedirs(self.workdir, exist_ok=True)
        os.makedirs(self.tasks_dir, exist_ok=True)

        self._load_state()

    def _emit(self, event_type: str, data: Any = None) -> None:
        if self.on_event:
            try:
                self.on_event(event_type, data)
            except Exception:
                pass

    def _save_state(self) -> None:
        try:
            with self._lock:
                q_data = [t.to_dict() for t in self._queue]
                tmp = self.queue_file + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(q_data, fh, indent=2)
                os.replace(tmp, self.queue_file)

                c_data = [t.to_dict() for t in self._completed[-200:]]
                c_tmp = self.completed_file + ".tmp"
                with open(c_tmp, "w", encoding="utf-8") as fh:
                    json.dump(c_data, fh, indent=2)
                os.replace(c_tmp, self.completed_file)

                stats = {
                    "total_points": self.total_points,
                    "solves_count": self.solves_count,
                    "fails_count": self.fails_count,
                    "completed_count": len(self._completed),
                    "last_updated": dt.datetime.now().isoformat(),
                }
                st_tmp = self.stats_file + ".tmp"
                with open(st_tmp, "w", encoding="utf-8") as fh:
                    json.dump(stats, fh, indent=2)
                os.replace(st_tmp, self.stats_file)
        except OSError:
            pass

    def _load_state(self) -> None:
        try:
            if os.path.exists(self.queue_file):
                with open(self.queue_file, "r", encoding="utf-8") as fh:
                    raw = json.load(fh)
                    loaded = [CTFTask.from_dict(d) for d in raw if isinstance(d, dict)]
                    # Crash recovery: reset interrupted in-progress tasks back to pending
                    for t in loaded:
                        if t.status in ("triage", "solving", "escalating", "submitting", "running"):
                            t.status = "pending"
                            t.add_log("recovery", "Recovered interrupted task back to pending after restart", level="warn")
                    self._queue = loaded
            if os.path.exists(self.completed_file):
                with open(self.completed_file, "r", encoding="utf-8") as fh:
                    raw_c = json.load(fh)
                    self._completed = [CTFTask.from_dict(d) for d in raw_c if isinstance(d, dict)]
            if os.path.exists(self.stats_file):
                with open(self.stats_file, "r", encoding="utf-8") as fh:
                    st = json.load(fh)
                    self.total_points = st.get("total_points", 0)
                    self.solves_count = st.get("solves_count", 0)
                    self.fails_count = st.get("fails_count", 0)
        except Exception:
            pass

    def enqueue(
        self,
        target: str = "",
        name: str = "",
        category: str = "auto",
        briefing: str = "",
        points: int = 0,
        challenge_id: str = "",
        files: Optional[List[str]] = None,
        force: bool = False,
    ) -> CTFTask:
        """Enqueue a new challenge into the worker queue (deduplicated across active and solved)."""
        task = CTFTask(
            target=target,
            name=name,
            category=category,
            briefing=briefing,
            points=points,
            challenge_id=challenge_id,
            event=self.event,
            flag_format=self.flag_format,
            files=files,
        )
        task.max_retries = self.max_retries
        task.workdir = os.path.join(self.tasks_dir, task.id)
        with self._lock:
            if not force:
                for existing in self._queue:
                    if challenge_id and existing.challenge_id == challenge_id:
                        return existing
                    if target and existing.target == target and existing.briefing == (briefing or "").strip():
                        return existing
                for done_t in self._completed:
                    if done_t.status == "solved":
                        if challenge_id and done_t.challenge_id == challenge_id:
                            return done_t
                        if target and done_t.target == target and done_t.briefing == (briefing or "").strip():
                            return done_t
            self._queue.append(task)
        task.add_log("enqueue", f"Enqueued {task.name} ({task.category}, pts={task.points})")
        self._save_state()
        self._emit("task_enqueued", task.to_dict())
        return task

    def get_queue(self) -> List[dict]:
        with self._lock:
            return [t.to_dict() for t in self._queue]

    def get_completed(self) -> List[dict]:
        with self._lock:
            return [t.to_dict() for t in self._completed]

    def clear_queue(self) -> None:
        with self._lock:
            self._queue.clear()
        self._save_state()
        self._emit("queue_cleared")

    def sync_scoreboard(self, categories: Optional[List[str]] = None, download_files: bool = True) -> dict:
        """Query scoreboard, download attachments, and enqueue all unsolved challenges."""
        self._emit("scoreboard_sync_start")
        challs = self.scoreboard.fetch_challenges()
        if not challs:
            conn = self.scoreboard.test_connection()
            return {"ok": False, "error": conn.get("error", "No challenges returned from scoreboard")}

        enqueued_count = 0
        already_solved_count = 0
        target_cats = [c.lower() for c in categories] if categories else []

        for ch in challs:
            cid = str(ch.get("id"))
            cname = ch.get("name", f"Chall-{cid}")
            cat = (ch.get("category") or "misc").lower()
            pts = int(ch.get("value") or 0)
            is_solved = bool(ch.get("solved"))

            if is_solved:
                already_solved_count += 1
                continue

            if target_cats and cat not in target_cats:
                continue

            # Fetch details (briefing, connection info, files)
            detail = self.scoreboard.fetch_challenge_detail(cid)
            desc = detail.get("description") or ch.get("description") or ""
            conn_info = detail.get("connection_info") or ""
            file_urls = detail.get("files") or ch.get("files") or []

            combined_briefing = desc
            if conn_info:
                combined_briefing += f"\nConnection: {conn_info}"

            local_files = []
            target = conn_info.strip() if conn_info else ""

            if download_files and file_urls:
                chall_dir = os.path.join(WORKSPACE, "challenges", f"{cat}_{cid}_{re.sub(r'[^a-zA-Z0-9]', '_', cname)}")
                for f_url in file_urls:
                    local_path = self.scoreboard.download_file(f_url, chall_dir)
                    if local_path:
                        local_files.append(local_path)
                        # Set primary target to the first downloaded challenge file
                        if not target or not os.path.isfile(target):
                            target = local_path

            self.enqueue(
                target=target,
                name=cname,
                category=cat,
                briefing=combined_briefing,
                points=pts,
                challenge_id=cid,
                files=local_files,
            )
            enqueued_count += 1

        self._emit("scoreboard_sync_complete", {"enqueued": enqueued_count, "already_solved": already_solved_count})
        return {"ok": True, "enqueued": enqueued_count, "already_solved": already_solved_count, "total": len(challs)}

    def _scan_inbox(self) -> None:
        """Scan inbox folders for new challenge files or archives."""
        for inbox in self.inbox_dirs:
            if not os.path.isdir(inbox):
                continue
            for item in os.listdir(inbox):
                full_path = os.path.join(inbox, item)
                if full_path in self._seen_inbox_files or item.startswith((".", "tmp_")):
                    continue

                # Wait for file write settling
                try:
                    s1 = os.path.getsize(full_path)
                    time.sleep(0.1)
                    s2 = os.path.getsize(full_path)
                    if s1 != s2:
                        continue
                except OSError:
                    continue

                self._seen_inbox_files.add(full_path)

                # Auto-unpack archives safely (Zip-Slip protected)
                from .automation import get_automation_engine
                auto_eng = get_automation_engine()
                if zipfile.is_zipfile(full_path):
                    extract_dir = os.path.join(self.workdir, "extracted", os.path.splitext(item)[0])
                    os.makedirs(extract_dir, exist_ok=True)
                    real_base = os.path.realpath(extract_dir)
                    try:
                        with zipfile.ZipFile(full_path, "r") as zf:
                            for member in zf.infolist():
                                target_path = os.path.realpath(os.path.join(real_base, member.filename))
                                if not (target_path == real_base or target_path.startswith(real_base + os.sep)):
                                    raise ValueError(f"Blocked unsafe zip path: {member.filename}")
                            zf.extractall(extract_dir)
                        candidates = [os.path.join(extract_dir, f) for f in os.listdir(extract_dir) if not f.startswith(".")]
                        for cand in candidates:
                            auto_eng.dispatch("on_file_drop", {"path": cand}, dedup_key=cand)
                            self.enqueue(target=cand, name=f"{item}::{os.path.basename(cand)}")
                    except Exception:
                        auto_eng.dispatch("on_file_drop", {"path": full_path}, dedup_key=full_path)
                        self.enqueue(target=full_path, name=item)
                else:
                    auto_eng.dispatch("on_file_drop", {"path": full_path}, dedup_key=full_path)
                    self.enqueue(target=full_path, name=item)

    # -------------------------------------------------------------------------
    # Active Solving Loop (Multi-Tier)
    # -------------------------------------------------------------------------
    def _execute_tier1_triage(self, task: CTFTask) -> List[dict]:
        """Tier 1: Instant deterministic triage and recursive magic BFS decoders."""
        task.stages_run.append("tier1_triage")
        from gui import server as gui_server

        res = gui_server.solve(
            target=task.target,
            description=task.briefing,
            use_ai=False,
            category=task.category,
            event=task.event,
            engine="triage",
            flag_format=task.flag_format,
        )
        task.report_md = res.get("markdown", "")
        return res.get("flags") or []

    def _execute_tier2_solvers(self, task: CTFTask) -> List[dict]:
        """Tier 2: Category-specific heuristic solvers (angr, RSA, hashcat/john, forensics)."""
        task.stages_run.append("tier2_solvers")
        found_flags: List[dict] = []
        target = task.target
        cat = task.category

        # REV & PWN: angr auto-exploration & pwn scaffolding
        if (cat in ("rev", "pwn", "binary", "auto")) and target and os.path.isfile(target):
            angr_script = os.path.join(SOLVERS_DIR, "angr_solve.py")
            if os.path.exists(angr_script):
                ar = tool_run([PYTHON_BIN, angr_script, target], timeout=90)
                if ar.ok() or ar.found:
                    body = ar.stdout or ar.stderr
                    scanned = flagmod.scan_text(body)
                    for f in scanned:
                        f["source"] = "angr_solver"
                        found_flags.append(f)

            if cat in ("pwn", "auto"):
                pwn_script = os.path.join(SOLVERS_DIR, "pwn_scaffold.py")
                if os.path.exists(pwn_script):
                    ps = tool_run([PYTHON_BIN, pwn_script, target, task.workdir], timeout=60)
                    if ps.ok() or ps.found:
                        scanned = flagmod.scan_text(ps.stdout)
                        for f in scanned:
                            f["source"] = "pwn_scaffold"
                            found_flags.append(f)

        # CRYPTO & REV: Z3 Constraint Solver for equation blocks
        if cat in ("crypto", "rev", "misc", "auto"):
            text_for_z3 = ""
            if target and os.path.isfile(target):
                try:
                    with open(target, "r", errors="replace") as fh:
                        text_for_z3 = fh.read(50000)
                except OSError:
                    pass
            elif task.briefing:
                text_for_z3 = task.briefing

            if text_for_z3:
                try:
                    from .solvers import z3_solve
                    z3_res = z3_solve.scan_and_solve(text_for_z3)
                    if z3_res.get("solved"):
                        for f in z3_res.get("flags", []):
                            f["source"] = "z3_constraint_solver"
                            found_flags.append(f)
                except Exception:
                    pass

        # CRYPTO: RSA attacks & Hash cracking
        if cat in ("crypto", "misc", "auto"):
            # Check RSA
            rsa_script = os.path.join(SOLVERS_DIR, "rsa_solve.py")
            content_to_check = ""
            if target and os.path.isfile(target):
                try:
                    with open(target, "r", errors="replace") as fh:
                        content_to_check = fh.read(100000)
                except OSError:
                    pass
            elif task.briefing:
                content_to_check = task.briefing

            if content_to_check and ("BEGIN" in content_to_check or any(k in content_to_check for k in ("n =", "e =", "c ="))):
                tmp_rsa = os.path.join(task.workdir, "rsa_input.txt")
                with open(tmp_rsa, "w", encoding="utf-8") as fh:
                    fh.write(content_to_check)
                rr = tool_run([PYTHON_BIN, rsa_script, tmp_rsa], timeout=100)
                if rr.ok() or rr.found:
                    for f in flagmod.scan_text(rr.stdout):
                        f["source"] = "rsa_solver"
                        found_flags.append(f)

                try:
                    from .solvers import sage_crypto
                    sage_res = sage_crypto.parse_and_attack(content_to_check)
                    for f in sage_res.get("flags", []):
                        f["source"] = "sage_crypto_solver"
                        found_flags.append(f)
                except Exception:
                    pass

        # FORENSICS & STEGO: QR codes, LSB planes, deep PCAP, deep audio
        if (cat in ("forensics", "image", "stego", "auto")) and target and os.path.isfile(target):
            lower_target = target.lower()
            if lower_target.endswith((".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp")):
                try:
                    from .solvers import qr_visual
                    qr_res = qr_visual.solve(target, task.workdir)
                    for f in qr_res.get("flags", []):
                        f["source"] = "qr_visual_solver"
                        found_flags.append(f)
                except Exception:
                    pass
                if lower_target.endswith(".png"):
                    try:
                        from .solvers import png_forensics
                        png_res = png_forensics.solve(target, task.workdir)
                        for f in png_res.get("flags", []):
                            f["source"] = "png_forensics_solver"
                            found_flags.append(f)
                    except Exception:
                        pass
            elif lower_target.endswith((".wav", ".mp3", ".ogg", ".flac")):
                try:
                    from .solvers import audio_deep
                    a_res = audio_deep.solve(target, task.workdir)
                    for f in a_res.get("flags", []):
                        f["source"] = "audio_deep_solver"
                        found_flags.append(f)
                except Exception:
                    pass
            elif lower_target.endswith((".pcap", ".pcapng", ".cap")):
                try:
                    from .solvers import pcap_deep
                    pcap_res = pcap_deep.solve(target, task.workdir)
                    for f in pcap_res.get("flags", []):
                        f["source"] = "pcap_deep_solver"
                        found_flags.append(f)
                except Exception:
                    pass

            if have("exiftool"):
                ex = tool_run(["exiftool", target])
                if ex.ok():
                    for f in flagmod.scan_text(ex.stdout):
                        f["source"] = "exiftool_metadata"
                        found_flags.append(f)

            # Volatility 3 Memory Forensics
            try:
                from .solvers import volatility_solve
                if volatility_solve.is_memory_dump(target):
                    vol_res = volatility_solve.solve(target, task.workdir)
                    for f in vol_res.get("flags", []):
                        f["source"] = "volatility_memory_solver"
                        found_flags.append(f)
            except Exception:
                pass

            # Deep Document and PDF stream carving
            try:
                from .solvers import doc_carve
                if target.lower().endswith((".pdf", ".docx", ".pptx", ".xlsx")):
                    dc_res = doc_carve.solve(target, task.workdir)
                    for f in dc_res.get("flags", []):
                        f["source"] = "doc_carve_solver"
                        found_flags.append(f)
            except Exception:
                pass

        # CRYPTO: Esoteric & Classical ciphers (DNA, T9, NATO, Polybius, Rail fence)
        if cat in ("crypto", "misc", "auto"):
            content_for_eso = ""
            if target and os.path.isfile(target):
                try:
                    with open(target, "r", errors="replace") as fh:
                        content_for_eso = fh.read(20000)
                except OSError:
                    pass
            elif task.briefing:
                content_for_eso = task.briefing
            if content_for_eso:
                try:
                    from .solvers import esoteric_ciphers
                    for eso in esoteric_ciphers.solve(content_for_eso):
                        for f in eso.get("flags", []):
                            f["source"] = f"esoteric_cipher_{eso['method']}"
                            found_flags.append(f)
                except Exception:
                    pass

        # REV: symbolic.py (deadline-aware crackme recovery)
        if (cat in ("rev", "pwn", "binary", "auto")) and target and os.path.isfile(target):
            try:
                from .solvers import symbolic
                if symbolic.static_precheck(target).get("candidate"):
                    sym_res = symbolic.solve(target, task.workdir)
                    for f in sym_res.get("flags", []):
                        f["source"] = "symbolic_crackme"
                        found_flags.append(f)
            except Exception:
                pass

        # WEB: Fingerprinting, SSTI / SQLi automated probes and JWT attacks
        if (cat in ("web", "url", "auto")) and target and target.startswith(("http://", "https://")):
            try:
                from .solvers import web_fingerprint
                fp_res = web_fingerprint.solve(target, task.workdir)
                for f in fp_res.get("flags", []):
                    f["source"] = "web_fingerprint"
                    found_flags.append(f)
            except Exception:
                pass

            try:
                from .solvers import jwt_web
                web_probe = jwt_web.probe_ssti_sqli(target)
                for f in web_probe.get("flags", []):
                    f["source"] = "web_vuln_prober"
                    found_flags.append(f)
            except Exception:
                pass

            try:
                from .solvers import web_arsenal
                lfi_probe = web_arsenal.probe_lfi(target)
                for f in lfi_probe.get("flags", []):
                    f["source"] = "lfi_prober"
                    found_flags.append(f)
            except Exception:
                pass

        return found_flags

    def _execute_tier3_agent_escalation(self, task: CTFTask) -> List[dict]:
        """Tier 3: Autonomous AI Agent Escalation (ALL.AUTO / GOD / Swarm / Claude MCP / AGY)."""
        task.stages_run.append("tier3_agent_escalation")
        from gui import server as gui_server

        engine = self.escalate_engine
        if engine in ("none", "off", "triage"):
            return []

        if engine == "god":
            from .god import GodSolver
            res = GodSolver(event="", flag_format=task.flag_format, auto_submit=False).solve(
                target=task.target,
                briefing=task.briefing,
                category=task.category,
                flag_format=task.flag_format,
            )
        elif engine == "swarm":
            from .swarm import get_swarm
            res = get_swarm(event=task.event, flag_format=task.flag_format).solve(
                target=task.target,
                briefing=task.briefing,
                category=task.category,
                flag_format=task.flag_format,
            )
        elif engine in ("pwn", "rev", "crypto", "web", "forensics", "osint"):
            from .specialists import get_specialist
            res = get_specialist(engine).solve(
                target=task.target,
                briefing=task.briefing,
                evidence=task.report_md,
                workdir=task.workdir,
                provider="all",
                flag_format=task.flag_format,
            )
        elif engine == "all":
            res = gui_server.escalate(
                target=task.target,
                description=task.briefing,
                category=task.category,
                event=task.event,
                flag_format=task.flag_format,
            )
        else:
            res = gui_server.deep(
                target=task.target,
                description=task.briefing,
                provider=engine,
                category=task.category,
                event=task.event,
                flag_format=task.flag_format,
            )

        task.report_md = res.get("markdown", "") or task.report_md
        return res.get("flags") or []

    def _validate_and_filter_flags(self, flags: List[dict], flag_format: str = "", target: str = "") -> List[dict]:
        """Strict validation: ensure format matches, exclude placeholders, and calibrate confidence."""
        from .planner import verify_flag_candidate

        valid: List[dict] = []
        fmt = flag_format or self.flag_format
        seen: set[str] = set()
        for f in flags:
            vf = verify_flag_candidate(f, fmt, target=target)
            cand = vf.get("flag", "")
            if not cand or not vf.get("verified") or cand in seen:
                continue
            seen.add(cand)
            clean = dict(f)
            clean["flag"] = cand
            clean["confidence"] = vf["confidence"]
            valid.append(clean)
        valid.sort(key=lambda d: (-int(d.get("confidence", 50)), -len(d.get("flag", ""))))
        return valid

    def process_task(self, task: CTFTask) -> bool:
        """Execute active worker solving cycle on a single challenge with retry & recovery."""
        from .automation import get_automation_engine

        task.started_at = time.time()
        task.status = "triage"
        os.makedirs(task.workdir, exist_ok=True)
        task.add_log("start", f"Starting attempt {task.retry_count + 1}/{task.max_retries + 1} (engine={self.escalate_engine}, dry_run={self.dry_run})")
        with self._lock:
            self._current_task = task
            self._active_tasks[task.id] = task
        self._emit("task_started", task.to_dict())

        requeue_for_retry = False
        auto_eng = get_automation_engine()

        try:
            # 1. Tier 1: Instant Triage
            flags = self._execute_tier1_triage(task)
            flags = self._validate_and_filter_flags(flags, task.flag_format, target=task.target)
            task.add_log("tier1", f"Tier 1 triage produced {len(flags)} verified candidate(s)")

            # 2. Tier 2: Heuristic Domain Solvers
            if not flags:
                task.status = "solving"
                self._emit("task_phase_change", {"task": task.id, "phase": "tier2_solvers"})
                t2_flags = self._execute_tier2_solvers(task)
                flags.extend(self._validate_and_filter_flags(t2_flags, task.flag_format, target=task.target))
                task.add_log("tier2", f"Tier 2 solvers produced {len(flags)} candidate(s)")

            # 3. Tier 3: AI Agent Escalation
            if not flags and self.escalate_engine not in ("none", "off", "triage"):
                task.status = "escalating"
                self._emit("task_phase_change", {"task": task.id, "phase": "tier3_agent_escalation"})
                t3_flags = self._execute_tier3_agent_escalation(task)
                flags.extend(self._validate_and_filter_flags(t3_flags, task.flag_format, target=task.target))
                task.add_log("tier3", f"Tier 3 ({self.escalate_engine}) produced {len(flags)} candidate(s)")

            task.flags = flags

            # 4. Handle flag discovery & permission-gated auto-submission
            if flags:
                top_entry = flags[0]
                top_flag = top_entry["flag"]
                top_conf = int(top_entry.get("confidence", 50))
                task.solved_flag = top_flag
                task.solved_by = top_entry.get("source", "worker")
                task.add_log("captured", f"Captured flag via {task.solved_by} (conf={top_conf})")

                if self.auto_submit and task.challenge_id:
                    if self.dry_run:
                        task.submission_verdict = {"status": "dry_run", "message": "Skipped submission (dry_run=True)"}
                        task.add_log("submit", "Skipped scoreboard submit (dry_run=True)")
                    elif top_conf < self.min_submit_confidence:
                        task.submission_verdict = {
                            "status": "skipped_low_confidence",
                            "message": f"Confidence {top_conf} < min_submit_confidence {self.min_submit_confidence}",
                        }
                        task.add_log("submit", task.submission_verdict["message"], level="warn")
                    else:
                        task.status = "submitting"
                        self._emit("task_phase_change", {"task": task.id, "phase": "submitting_flag"})
                        verdict = self.scoreboard.submit_flag(top_flag, task.challenge_id)
                        task.submission_verdict = verdict
                        task.add_log("submit", f"Scoreboard verdict: {verdict.get('status')} — {verdict.get('message')}")
                        if verdict.get("status") == "correct":
                            self.total_points += task.points
                            self._emit("flag_submitted_correct", {"task": task.id, "flag": top_flag, "points": task.points})
                        elif verdict.get("status") == "already_solved":
                            self._emit("flag_already_solved", {"task": task.id, "flag": top_flag})
                        else:
                            self._emit("flag_submission_rejected", {"task": task.id, "verdict": verdict})

                # Vault save & writeup generation
                try:
                    ensure_event(task.event)
                    add_solve(
                        event_name=task.event,
                        res={
                            "target": {"kind": "worker", "subkind": task.category, "raw": task.target or task.name},
                            "workdir": task.workdir,
                            "briefing": task.briefing,
                            "steps": [{"step": task.solved_by or "worker",
                                       "summary": f"Solved {task.name} ({task.category})",
                                       "output": task.report_md[:2000],
                                       "flags": flags}],
                        },
                        flag=top_flag,
                        engine=task.solved_by,
                    )
                except Exception as ve:
                    task.add_log("vault", f"Vault save warning: {ve}", level="warn")

                auto_eng.dispatch(
                    "on_flag_captured",
                    {
                        "task_id": task.id,
                        "name": task.name,
                        "category": task.category,
                        "points": task.points,
                        "flag": top_flag,
                        "confidence": top_conf,
                        "solved_by": task.solved_by,
                    },
                    dedup_key=f"{task.id}:{top_flag}",
                )

                task.status = "solved"
                with self._lock:
                    self.solves_count += 1
                self._emit("task_solved", task.to_dict())
                return True
            else:
                task.status = "failed"
                task.error = "No flag captured within available solver budget"
                task.add_log("failed", task.error, level="warn")
                with self._lock:
                    self.fails_count += 1
                self._emit("task_failed", task.to_dict())
                return False

        except Exception as e:
            err_msg = f"Worker exception: {e}"
            task.add_log("error", err_msg, level="error")
            auto_eng.dispatch("on_task_failure", {"task_id": task.id, "name": task.name, "error": str(e)})
            if task.retry_count < task.max_retries:
                task.retry_count += 1
                backoff = self.retry_backoff_sec * task.retry_count
                task.next_retry_at = time.time() + backoff
                task.status = "pending"
                task.error = err_msg
                requeue_for_retry = True
                task.add_log("retry", f"Scheduled retry {task.retry_count}/{task.max_retries} in {backoff:.1f}s", level="warn")
                self._emit("task_retry_scheduled", task.to_dict())
                return False
            task.status = "failed"
            task.error = err_msg
            with self._lock:
                self.fails_count += 1
            self._emit("task_error", {"task": task.id, "error": str(e)})
            return False
        finally:
            task.finished_at = time.time()
            task.duration_sec = round(task.finished_at - task.started_at, 2)
            with self._lock:
                self._active_tasks.pop(task.id, None)
                if self._current_task is task:
                    self._current_task = None
                if not requeue_for_retry:
                    if task in self._queue:
                        self._queue.remove(task)
                    if task not in self._completed:
                        self._completed.append(task)
            self._save_state()

    def _claim_next_task(self) -> Optional[CTFTask]:
        now = time.time()
        with self._lock:
            eligible = [
                t for t in self._queue
                if t.status == "pending" and t.id not in self._active_tasks and t.next_retry_at <= now
            ]
            if not eligible:
                return None
            if self.strategy == "easy-first":
                eligible.sort(key=lambda t: (t.points if t.points > 0 else 999999, t.created_at))
            elif self.strategy == "high-points":
                eligible.sort(key=lambda t: (-t.points, t.created_at))
            else:
                eligible.sort(key=lambda t: t.created_at)
            task = eligible[0]
            task.status = "triage"
            self._active_tasks[task.id] = task
            return task

    def process_next(self) -> Optional[CTFTask]:
        """Pops and executes the highest-priority eligible challenge according to strategy."""
        task = self._claim_next_task()
        if not task:
            return None
        self.process_task(task)
        return task

    def start(self) -> None:
        """Start background worker thread."""
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self.state = "running"
            self._thread = threading.Thread(target=self._worker_loop, name="krypt-worker", daemon=True)
            self._thread.start()
        self._emit("worker_started")

    def stop(self) -> None:
        """Stop background worker thread."""
        self._stop_event.set()
        with self._lock:
            self.state = "stopped"
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._emit("worker_stopped")

    def _worker_loop(self) -> None:
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            inflight: set[concurrent.futures.Future] = set()
            while not self._stop_event.is_set():
                self._scan_inbox()
                if (
                    self.sync_interval_sec > 0
                    and self.scoreboard
                    and self.scoreboard.is_configured
                    and time.time() - self._last_sync_at >= self.sync_interval_sec
                ):
                    self._last_sync_at = time.time()
                    try:
                        self.sync_scoreboard()
                    except Exception:
                        pass

                inflight = {f for f in inflight if not f.done()}
                dispatched = False
                while len(inflight) < self.concurrency and not self._stop_event.is_set():
                    task = self._claim_next_task()
                    if not task:
                        break
                    inflight.add(pool.submit(self.process_task, task))
                    dispatched = True

                if not inflight and not dispatched:
                    self.state = "idle"
                    self._stop_event.wait(self.poll_interval)
                else:
                    self.state = "running"
                    self._stop_event.wait(0.15)

    def status(self) -> dict:
        """Return live health and statistics."""
        with self._lock:
            cur = self._current_task.to_dict() if self._current_task else None
            return {
                "ok": True,
                "state": self.state,
                "event": self.event,
                "strategy": self.strategy,
                "flag_format": self.flag_format,
                "queue_length": len(self._queue),
                "active_count": len(self._active_tasks),
                "completed_count": len(self._completed),
                "solves_count": self.solves_count,
                "fails_count": self.fails_count,
                "total_points": self.total_points,
                "current_task": cur,
                "inbox_dirs": self.inbox_dirs,
                "auto_submit": self.auto_submit,
                "escalate_engine": self.escalate_engine,
                "concurrency": self.concurrency,
                "max_retries": self.max_retries,
                "dry_run": self.dry_run,
                "allow_mcp": self.allow_mcp,
                "allow_active": self.allow_active,
                "min_submit_confidence": self.min_submit_confidence,
                "sync_interval_sec": self.sync_interval_sec,
            }


# Global singleton access
_WORKER_INSTANCE: Optional[CTFWorker] = None


def get_worker(event: str = "default") -> CTFWorker:
    global _WORKER_INSTANCE
    if _WORKER_INSTANCE is None:
        _WORKER_INSTANCE = CTFWorker(event=event)
    elif event and event != "default":
        _WORKER_INSTANCE.event = event
    return _WORKER_INSTANCE


def run_cli(worker: CTFWorker, continuous: bool = True) -> int:
    """Run worker in the foreground with live ANSI terminal output."""
    _COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    _C = {
        "g": "\033[92m", "y": "\033[93m", "c": "\033[96m", "m": "\033[95m",
        "r": "\033[91m", "d": "\033[90m", "b": "\033[1m", "x": "\033[0m"
    } if _COLOR else dict.fromkeys("gymrdcbx", "")

    def on_event(ev: str, data: Any):
        ts = dt.datetime.now().strftime("%H:%M:%S")
        if ev == "task_enqueued":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['c']}[+]{_C['x']} Enqueued: {_C['b']}{data.get('name')}{_C['x']} "
                  f"({data.get('category')}, {data.get('points')} pts)")
        elif ev == "task_started":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['b']}[*] Solving:{_C['x']} {data.get('name')} "
                  f"{_C['d']}[{data.get('target') or data.get('briefing')[:40]}]{_C['x']}")
        elif ev == "task_phase_change":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['y']}[~]{_C['x']} Phase: {_C['b']}{data.get('phase')}{_C['x']}")
        elif ev == "task_retry_scheduled":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['y']}[↻]{_C['x']} Retry {data.get('retry_count')}/{data.get('max_retries')} scheduled for {data.get('name')}")
        elif ev == "task_solved":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['g']}[✓] SOLVED:{_C['x']} {_C['b']}{data.get('name')}{_C['x']} "
                  f"in {data.get('duration_sec')}s! Flag: {_C['g']}{_C['b']}{data.get('solved_flag')}{_C['x']}")
        elif ev == "task_failed":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['r']}[✗] FAILED:{_C['x']} {data.get('name')} — {data.get('error')}")
        elif ev == "flag_submitted_correct":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['m']}[★] SCOREBOARD:{_C['x']} {_C['g']}{_C['b']}FLAG ACCEPTED!{_C['x']} "
                  f"(+{data.get('points')} pts) | Total: {_C['b']}{worker.total_points} pts{_C['x']}")
        elif ev == "flag_already_solved":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['y']}[-] SCOREBOARD:{_C['x']} Already solved on platform.")
        elif ev == "flag_submission_rejected":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['r']}[!] SCOREBOARD REJECTED:{_C['x']} {data.get('verdict', {}).get('message')}")
        elif ev == "scoreboard_sync_complete":
            print(f"{_C['d']}[{ts}]{_C['x']} {_C['c']}[i]{_C['x']} Scoreboard synced: "
                  f"{_C['b']}{data.get('enqueued')}{_C['x']} challenge(s) enqueued.")

    worker.on_event = on_event

    print(f"\n{_C['b']}========================================================================{_C['x']}")
    print(f"                 {_C['c']}◆ KRYPT · ACTIVE CTF WORKER DAEMON ◆{_C['x']}")
    print(f"{_C['b']}========================================================================{_C['x']}")
    print(f"Event: {_C['b']}{worker.event}{_C['x']} | Engine: {_C['b']}{worker.escalate_engine}{_C['x']} | Auto-Submit: {_C['g'] if worker.auto_submit else _C['d']}{worker.auto_submit}{_C['x']}")
    print(f"Inboxes: {', '.join(worker.inbox_dirs)}")
    print(f"Scoreboard: {_C['b']}{worker.scoreboard.url or 'None'}{_C['x']} ({worker.scoreboard.platform})")
    print(f"{_C['d']}Press Ctrl+C to stop worker.{_C['x']}\n")

    try:
        if not continuous:
            worker._scan_inbox()
            while worker.process_next():
                pass
            print(f"\n{_C['g']}[*] Queue empty. Worker finished single pass.{_C['x']}")
            return 0

        while True:
            worker._scan_inbox()
            task = worker.process_next()
            if not task:
                time.sleep(worker.poll_interval)
    except KeyboardInterrupt:
        print(f"\n{_C['y']}[!] Worker interrupted by operator. Cleaning up...{_C['x']}")
        return 0

