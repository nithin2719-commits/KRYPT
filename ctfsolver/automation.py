"""KRYPT Automation Trigger, Policy & Scheduling Engine.

Provides:
  - Declarative trigger rules (`on_file_drop`, `on_flag_captured`, `on_task_failure`, `on_schedule`)
  - Permission & safety policy gates (`dry_run`, `allow_mcp`, `allow_active_exploit`, `min_submit_confidence`)
  - Duplicate event suppression with bounded memory
  - Structured JSONL audit logging (`workspace/automation.log`)
"""
from __future__ import annotations

import datetime as dt
import json
import os
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.join(ROOT, "workspace")
TRIGGERS_PATH = os.path.expanduser("~/.config/krypt/triggers.json")
AUDIT_LOG = os.path.join(WORKSPACE, "automation.log")


@dataclass
class TriggerRule:
    id: str
    event: str  # on_file_drop | on_flag_captured | on_task_failure | on_schedule
    action: str  # triage | god | enqueue | notify_webhook | sync_scoreboard | retry_escalate
    enabled: bool = True
    match: dict[str, Any] = field(default_factory=dict)
    require_permission: str = "read_only"  # read_only | analysis | active
    cooldown_sec: float = 2.0
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "event": self.event,
            "action": self.action,
            "enabled": self.enabled,
            "match": dict(self.match),
            "require_permission": self.require_permission,
            "cooldown_sec": self.cooldown_sec,
            "description": self.description,
        }


@dataclass
class AutomationPolicy:
    dry_run: bool = False
    allow_mcp: bool = True
    allow_active_exploit: bool = False
    auto_submit: bool = True
    min_submit_confidence: int = 85
    max_concurrent_tasks: int = 1
    default_max_retries: int = 1
    retry_backoff_sec: float = 2.0
    scoreboard_sync_interval_sec: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "allow_mcp": self.allow_mcp,
            "allow_active_exploit": self.allow_active_exploit,
            "auto_submit": self.auto_submit,
            "min_submit_confidence": self.min_submit_confidence,
            "max_concurrent_tasks": self.max_concurrent_tasks,
            "default_max_retries": self.default_max_retries,
            "retry_backoff_sec": self.retry_backoff_sec,
            "scoreboard_sync_interval_sec": self.scoreboard_sync_interval_sec,
        }


def _default_rules() -> list[TriggerRule]:
    return [
        TriggerRule(
            id="drop_auto_enqueue",
            event="on_file_drop",
            action="enqueue",
            enabled=True,
            match={},
            require_permission="read_only",
            cooldown_sec=0.5,
            description="Auto-enqueue new challenge files dropped into monitored inbox folders",
        ),
        TriggerRule(
            id="flag_webhook_alert",
            event="on_flag_captured",
            action="notify_webhook",
            enabled=True,
            match={"min_confidence": 80},
            require_permission="read_only",
            cooldown_sec=1.0,
            description="Send captured flags meeting confidence threshold to CTF_WEBHOOK_URL",
        ),
        TriggerRule(
            id="failure_retry_escalate",
            event="on_task_failure",
            action="retry_escalate",
            enabled=True,
            match={},
            require_permission="analysis",
            cooldown_sec=2.0,
            description="Retry failed transient tasks with exponential backoff before marking failed",
        ),
        TriggerRule(
            id="periodic_scoreboard_sync",
            event="on_schedule",
            action="sync_scoreboard",
            enabled=True,
            match={},
            require_permission="read_only",
            cooldown_sec=60.0,
            description="Periodically sync unsolved challenges from configured scoreboard when interval > 0",
        ),
    ]


class AutomationEngine:
    """Evaluates trigger rules, enforces permissions/dedup, and logs automation events."""

    def __init__(self, cfg_path: str = TRIGGERS_PATH, audit_log: str = AUDIT_LOG):
        self.cfg_path = cfg_path
        self.audit_log = audit_log
        self.policy = AutomationPolicy()
        self.rules: list[TriggerRule] = _default_rules()
        self._lock = threading.Lock()
        self._last_fired: dict[str, float] = {}
        self._seen_keys: list[str] = []
        self._seen_set: set[str] = set()
        self._max_seen = 1000
        self.reload()

    def reload(self) -> None:
        if not os.path.exists(self.cfg_path):
            return
        try:
            with open(self.cfg_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            p_raw = raw.get("policy") or {}
            if isinstance(p_raw, dict):
                for k in self.policy.to_dict():
                    if k in p_raw:
                        setattr(self.policy, k, p_raw[k])
            r_raw = raw.get("rules")
            if isinstance(r_raw, list):
                loaded = []
                for item in r_raw:
                    if isinstance(item, dict) and item.get("id") and item.get("event") and item.get("action"):
                        loaded.append(TriggerRule(
                            id=str(item["id"]),
                            event=str(item["event"]),
                            action=str(item["action"]),
                            enabled=bool(item.get("enabled", True)),
                            match=dict(item.get("match") or {}),
                            require_permission=str(item.get("require_permission", "read_only")),
                            cooldown_sec=float(item.get("cooldown_sec", 2.0)),
                            description=str(item.get("description", "")),
                        ))
                if loaded:
                    self.rules = loaded
        except Exception:
            pass

    def save(self) -> None:
        os.makedirs(os.path.dirname(self.cfg_path), exist_ok=True)
        payload = {
            "version": 1,
            "policy": self.policy.to_dict(),
            "rules": [r.to_dict() for r in self.rules],
        }
        tmp = self.cfg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp, self.cfg_path)

    def _audit(self, entry: dict[str, Any]) -> None:
        try:
            os.makedirs(os.path.dirname(self.audit_log), exist_ok=True)
            rec = {"ts": dt.datetime.now().isoformat(timespec="seconds"), **entry}
            with open(self.audit_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, default=str) + "\n")
        except OSError:
            pass

    def recent_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        if not os.path.exists(self.audit_log):
            return []
        try:
            with open(self.audit_log, "r", encoding="utf-8") as fh:
                lines = fh.readlines()[-limit:]
            out = []
            for ln in lines:
                ln = ln.strip()
                if ln:
                    try:
                        out.append(json.loads(ln))
                    except ValueError:
                        pass
            return out
        except OSError:
            return []

    def is_permitted(self, require_permission: str) -> bool:
        if require_permission == "active":
            return bool(self.policy.allow_active_exploit)
        return True

    def can_submit_flag(self, confidence: int) -> tuple[bool, str]:
        if self.policy.dry_run:
            return False, "dry_run enabled"
        if not self.policy.auto_submit:
            return False, "auto_submit disabled"
        if confidence < int(self.policy.min_submit_confidence):
            return False, f"confidence {confidence} below threshold {self.policy.min_submit_confidence}"
        return True, "allowed"

    def _check_dedup(self, dedup_key: str) -> bool:
        if not dedup_key:
            return True
        with self._lock:
            if dedup_key in self._seen_set:
                return False
            self._seen_set.add(dedup_key)
            self._seen_keys.append(dedup_key)
            if len(self._seen_keys) > self._max_seen:
                old = self._seen_keys.pop(0)
                self._seen_set.discard(old)
            return True

    def _matches_rule(self, rule: TriggerRule, payload: dict[str, Any]) -> bool:
        m = rule.match or {}
        if "extensions" in m and m["extensions"]:
            path = str(payload.get("path") or payload.get("target") or "").lower()
            if not any(path.endswith(ext.lower()) for ext in m["extensions"]):
                return False
        if "categories" in m and m["categories"]:
            cat = str(payload.get("category") or "").lower()
            if cat not in [c.lower() for c in m["categories"]]:
                return False
        if "min_confidence" in m:
            conf = int(payload.get("confidence", 0) or 0)
            if conf < int(m["min_confidence"]):
                return False
        return True

    def dispatch(
        self,
        event: str,
        payload: dict[str, Any] | None = None,
        *,
        dedup_key: str = "",
    ) -> list[dict[str, Any]]:
        """Evaluate matching trigger rules for `event` and execute built-in safe actions."""
        data = dict(payload or {})
        if dedup_key and not self._check_dedup(f"{event}:{dedup_key}"):
            return []

        now = time.time()
        actions_taken: list[dict[str, Any]] = []
        for rule in self.rules:
            if not rule.enabled or rule.event != event:
                continue
            if not self.is_permitted(rule.require_permission):
                self._audit({"event": event, "rule": rule.id, "status": "blocked_permission"})
                continue
            if not self._matches_rule(rule, data):
                continue

            with self._lock:
                last = self._last_fired.get(rule.id, 0.0)
                if now - last < rule.cooldown_sec:
                    continue
                self._last_fired[rule.id] = now

            if self.policy.dry_run:
                entry = {"rule": rule.id, "action": rule.action, "status": "dry_run"}
                actions_taken.append(entry)
                self._audit({"event": event, **entry, "payload": data})
                continue

            status = "matched"
            if rule.action == "notify_webhook":
                status = self._send_webhook(data)
            entry = {"rule": rule.id, "action": rule.action, "status": status}
            actions_taken.append(entry)
            self._audit({"event": event, **entry})

        return actions_taken

    def _send_webhook(self, data: dict[str, Any]) -> str:
        webhook_url = os.environ.get("CTF_WEBHOOK_URL", "").strip()
        if not webhook_url:
            return "skipped_no_webhook"
        try:
            flag = data.get("flag", "")
            name = data.get("name", "Challenge")
            cat = data.get("category", "misc")
            pts = data.get("points", 0)
            solved_by = data.get("solved_by", "krypt")
            msg = {
                "content": (
                    f"🚩 **[KRYPT] FLAG CAPTURED!**\n"
                    f"> Challenge: `{name}` ({cat})\n"
                    f"> Points: `+{pts}`\n"
                    f"> Solved by: `{solved_by}`\n"
                    f"```\n{flag}\n```"
                )
            }
            req = urllib.request.Request(
                webhook_url,
                data=json.dumps(msg).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "KRYPT/3.1"},
            )
            urllib.request.urlopen(req, timeout=5)
            return "sent"
        except Exception as e:
            return f"error:{e}"

    def status(self) -> dict[str, Any]:
        return {
            "policy": self.policy.to_dict(),
            "rules": [r.to_dict() for r in self.rules],
            "recent_audit": self.recent_audit(15),
        }


_ENGINE: AutomationEngine | None = None


def get_automation_engine() -> AutomationEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = AutomationEngine()
    return _ENGINE
