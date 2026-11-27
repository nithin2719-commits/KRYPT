"""Tests for MCP Hub, live Krypt FastMCP stdio server, AutomationEngine, and resilient CTFWorker."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import threading
import time
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from unittest.mock import MagicMock

import pytest

from ctfsolver.automation import AutomationEngine
from ctfsolver.mcp_hub import MCPHub
from ctfsolver.scoreboard import Scoreboard
from ctfsolver.worker import CTFTask, CTFWorker
from gui import server as gui_server


def test_mcp_hub_permissions_env_and_export(tmp_path, monkeypatch):
    cfg_path = tmp_path / "mcp.json"
    monkeypatch.setenv("TEST_GH_TOKEN", "ghp_secret123")
    cfg_path.write_text(json.dumps({
        "servers": {
            "github": {
                "enabled": True,
                "required_env": ["TEST_GH_TOKEN"],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${TEST_GH_TOKEN}"},
            },
            "hexstrike-ai": {
                "enabled": True,
                "command": sys.executable,
                "args": ["-c", "pass"],
                "health_url": "",
            },
        }
    }))
    hub = MCPHub(cfg_path=str(cfg_path))
    # Safe analysis tool allowed
    ok_safe, _ = hub.is_tool_permitted("hexstrike-ai", "checksec_analyze", allow_active=False)
    assert ok_safe is True

    # Destructive / active tools blocked unless allow_active=True
    ok_exec, reason = hub.is_tool_permitted("hexstrike-ai", "execute_command", allow_active=False)
    assert ok_exec is False
    assert "blocked" in reason

    ok_active, _ = hub.is_tool_permitted("hexstrike-ai", "execute_command", allow_active=True)
    assert ok_active is True

    exported = hub.export_client_config()
    assert "krypt" in exported["mcpServers"]


def test_krypt_mcp_server_stdio_roundtrip():
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "ctfsolver", "mcp-server"],
        env={**os.environ, "PYTHONPATH": repo_root},
    )

    async def _exercise():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_res = await session.list_tools()
                names = {t.name for t in tools_res.tools}
                assert "krypt_magic_decode" in names
                assert "krypt_plan" in names
                assert "krypt_triage" in names

                b64 = base64.b64encode(b"flag{mcp_stdio_verified}").decode("ascii")
                call_res = await session.call_tool("krypt_magic_decode", {"text_or_hex": b64})
                payload = json.loads(call_res.content[0].text)
                assert payload["found"] is True
                assert payload["encoded_flags"][0]["flag"] == "flag{mcp_stdio_verified}"

    asyncio.run(asyncio.wait_for(_exercise(), timeout=20))


def test_automation_engine_policy_dedup_and_audit(tmp_path):
    cfg = tmp_path / "triggers.json"
    audit = tmp_path / "automation.log"
    eng = AutomationEngine(cfg_path=str(cfg), audit_log=str(audit))

    assert eng.can_submit_flag(90)[0] is True
    assert eng.can_submit_flag(40)[0] is False

    eng.policy.dry_run = True
    assert eng.can_submit_flag(95)[0] is False

    first = eng.dispatch("on_file_drop", {"path": "/tmp/a.bin"}, dedup_key="a.bin")
    dup = eng.dispatch("on_file_drop", {"path": "/tmp/a.bin"}, dedup_key="a.bin")
    assert len(first) == 1
    assert first[0]["status"] == "dry_run"
    assert dup == []
    assert len(eng.recent_audit()) >= 1


def test_worker_crash_recovery_dedup_retry_and_dry_run(tmp_path):
    sb = MagicMock(spec=Scoreboard)
    sb.url = "https://mock.ctf"
    sb.platform = "ctfd"
    sb.is_configured = True

    # Simulate crashed in-progress task in queue file before worker starts
    q_file = tmp_path / "worker_queue.json"
    crashed_task = CTFTask(target="ZmxhZ3tjcmFzaF9yZWNvdmVyeX0=", name="Crashed", category="crypto")
    crashed_task.status = "solving"
    q_file.write_text(json.dumps([crashed_task.to_dict()]))

    w = CTFWorker(
        event="recovery-test",
        inbox_dirs=[str(tmp_path / "inbox")],
        scoreboard=sb,
        auto_submit=True,
        escalate_engine="none",
        workdir=str(tmp_path),
        dry_run=True,
        max_retries=1,
        retry_backoff_sec=0.05,
    )
    q = w.get_queue()
    assert len(q) == 1
    assert q[0]["status"] == "pending"

    # Dry-run solves locally without calling scoreboard.submit_flag
    f_chal = tmp_path / "secret.txt"
    f_chal.write_text(base64.b64encode(b"flag{worker_dry_run_ok}").decode("ascii"))
    t = w.enqueue(target=str(f_chal), name="DryChall", category="crypto", challenge_id="77", points=100)
    assert w.process_task(t) is True
    assert t.status == "solved"
    assert t.submission_verdict["status"] == "dry_run"
    sb.submit_flag.assert_not_called()
    assert os.path.isfile(os.path.join(t.workdir, "execution.log"))

    # Reload worker from disk -> completed task is persisted and deduplicated on re-enqueue
    w2 = CTFWorker(event="recovery-test", inbox_dirs=[str(tmp_path / "inbox")], scoreboard=sb, workdir=str(tmp_path), escalate_engine="none")
    assert any(c["challenge_id"] == "77" for c in w2.get_completed())
    dup = w2.enqueue(target=str(f_chal), name="DryChall", category="crypto", challenge_id="77")
    assert dup.status == "solved"
    assert all(item["challenge_id"] != "77" for item in w2.get_queue())


def test_worker_retry_on_transient_exception(tmp_path, monkeypatch):
    w = CTFWorker(
        event="retry-test",
        inbox_dirs=[str(tmp_path / "inbox")],
        escalate_engine="none",
        workdir=str(tmp_path),
        max_retries=1,
        retry_backoff_sec=0.02,
    )
    t = w.enqueue(target="abc", name="Flaky", category="crypto")

    attempts = {"n": 0}

    def flaky_t1(_task):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise ConnectionError("temporary failure")
        return [{"flag": "flag{retried_and_won}", "confidence": 95, "source": "test"}]

    monkeypatch.setattr(w, "_execute_tier1_triage", flaky_t1)
    assert w.process_task(t) is False
    assert t.status == "pending"
    assert t.retry_count == 1
    assert len(w.get_queue()) == 1

    time.sleep(0.05)
    t2 = w.process_next()
    assert t2 is not None and t2.status == "solved"
    assert t2.solved_flag == "flag{retried_and_won}"


def test_worker_inbox_blocks_zip_slip(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    zpath = inbox / "evil.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../../escaped.txt", "flag{zip_slip_blocked}")

    w = CTFWorker(event="zipslip", inbox_dirs=[str(inbox)], workdir=str(tmp_path), escalate_engine="none")
    w._scan_inbox()
    assert not (tmp_path / "escaped.txt").exists()


def test_gui_new_endpoints_plan_mcp_triggers_and_cancel(tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), gui_server.Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(base + "/api/mcp/status", timeout=5) as r:
            mcp_st = json.loads(r.read().decode("utf-8"))
        assert mcp_st["ok"] is True
        assert any(s["name"] == "ghidra" for s in mcp_st["servers"])

        with urllib.request.urlopen(base + "/api/triggers", timeout=5) as r:
            trig = json.loads(r.read().decode("utf-8"))
        assert trig["ok"] is True and len(trig["rules"]) >= 3

        req = urllib.request.Request(
            base + "/api/plan",
            data=json.dumps({"target": "https://example.com/?id=1", "category": "web"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            plan = json.loads(r.read().decode("utf-8"))
        assert plan["ok"] is True
        assert plan["profile"]["category"] == "web"
    finally:
        srv.shutdown()
        srv.server_close()
