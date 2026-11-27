"""Tests for KRYPT upgraded Web GUI server endpoints and AGX-style interactive TUI."""
from __future__ import annotations

import base64
import json
import os
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from ctfsolver import tui, vault
from gui import server as gui_server


@pytest.fixture
def isolated_vault(tmp_path, monkeypatch):
    vdir = tmp_path / "vault"
    wdir = vdir / "writeups"
    evf = vdir / "events.json"
    monkeypatch.setattr(vault, "VAULT", str(vdir))
    monkeypatch.setattr(vault, "EVENTS", str(evf))
    monkeypatch.setattr(vault, "WRITEUPS", str(wdir))
    return vdir


@pytest.fixture
def live_gui_server(isolated_vault, tmp_path, monkeypatch):
    monkeypatch.setattr(gui_server, "UPLOADS", str(tmp_path / "uploads"))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), gui_server.Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))


def _post_json(url: str, payload: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))


def test_gui_html_and_health_arsenal(live_gui_server):
    with urllib.request.urlopen(live_gui_server + "/", timeout=5) as r:
        html = r.read().decode("utf-8")
    assert "APEX · MULTI-TIER" in html
    assert "SWARM · AGENTS" in html
    assert "arsenaldrawer" in html
    assert "queuedrawer" in html
    assert "getEngine(" not in html  # regression check for old worker start bug

    health = _get_json(live_gui_server + "/api/health")
    assert health["ok"] is True
    assert health["version"] == "3.0"
    assert health["solvers_count"] >= 10

    arsenal = _get_json(live_gui_server + "/api/arsenal")
    assert arsenal["ok"] is True
    names = {s["name"] for s in arsenal["solvers"]}
    assert "web_fingerprint" in names
    assert "symbolic_crackme" in names


def test_gui_stage_upload_and_async_god_job(live_gui_server):
    b64 = base64.b64encode(b"flag{gui_async_god_3000}").decode("ascii")
    req = urllib.request.Request(
        live_gui_server + "/api/upload?stage_only=1",
        data=b64.encode("ascii"),
        headers={"X-Filename": "secret.txt", "Content-Type": "application/octet-stream"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        up = json.loads(r.read().decode("utf-8"))
    assert up["ok"] is True
    assert os.path.isfile(up["path"])

    job_start = _post_json(live_gui_server + "/api/jobs/start", {
        "target": up["path"],
        "description": "",
        "engine": "god",
        "category": "crypto",
        "event": "test-gui-job",
    })
    assert job_start["ok"] is True
    jid = job_start["job_id"]

    final = None
    for _ in range(40):
        st = _get_json(f"{live_gui_server}/api/jobs/status?id={jid}")
        if st["status"] in ("done", "error"):
            final = st
            break
        time.sleep(0.1)
    assert final is not None and final["status"] == "done"
    res = final["result"]
    assert res["solved"] is True
    assert res["flags"][0]["flag"] == "flag{gui_async_god_3000}"
    assert "target" in res and "steps" in res and "markdown" in res


def test_gui_worker_config_enqueue_and_task_lookup(live_gui_server, tmp_path):
    f = tmp_path / "chal.txt"
    f.write_text("flag{worker_api_ok}")
    cfg = _post_json(live_gui_server + "/api/worker/config", {"strategy": "high-points", "event": "test-cfg"})
    assert cfg["strategy"] == "high-points"

    enq = _post_json(live_gui_server + "/api/worker/enqueue", {
        "target": str(f),
        "name": "ApiTask",
        "category": "crypto",
        "points": 250,
    })
    assert enq["ok"] is True
    tid = enq["task"]["id"]

    tinfo = _get_json(f"{live_gui_server}/api/worker/task?id={tid}")
    assert tinfo["ok"] is True
    assert tinfo["task"]["name"] == "ApiTask"
    assert tinfo["task"]["points"] == 250

    _post_json(live_gui_server + "/api/worker/clear", {})


def test_tui_parse_hunt_input_variants(tmp_path):
    sample = tmp_path / "bin.dat"
    sample.write_bytes(b"hello")

    t1, b1 = tui._parse_hunt_input(f"'{sample}'")
    assert t1 == str(sample) and b1 == ""

    t2, b2 = tui._parse_hunt_input(f"{sample} reverse this binary")
    assert t2 == str(sample) and b2 == "reverse this binary"

    t3, b3 = tui._parse_hunt_input("https://ctf.local/chall?id=1")
    assert t3 == "https://ctf.local/chall?id=1" and b3 == ""

    t4, b4 = tui._parse_hunt_input("nc 10.10.10.2 1337")
    assert t4 == "10.10.10.2:1337" and b4 == ""

    t5, b5 = tui._parse_hunt_input("ZmxhZ3t0dWlfdGVzdH0=")
    assert t5 == "ZmxhZ3t0dWlfdGVzdH0="


def test_tui_welcome_card_and_commands(isolated_vault, monkeypatch):
    monkeypatch.setenv("KRYPT_NO_ANIM", "1")
    app = tui.KryptTUI(engine="god", category="auto", event="tui-test")

    if tui.HAS_RICH:
        info = tui._gather_env_info(app.state)
        for width in (110, 80, 44):
            card = tui.build_welcome_card(info, t=None, width=width)
            assert card is not None

    assert app.handle_line("/engine swarm") is True
    assert app.state["engine"] == "swarm"
    assert app.handle_line("/cat web") is True
    assert app.state["category"] == "web"
    assert app.handle_line("/fmt KRYPT{...}") is True
    assert app.state["flag_format"] == "KRYPT{...}"
    assert app.handle_line("/fmt clear") is True
    assert app.state["flag_format"] == ""
    assert app.handle_line("/solvers") is True
    assert app.handle_line("/help") is True

    b64 = base64.b64encode(b"flag{tui_god_mode_win}").decode("ascii")
    assert app.handle_line(f"/god {b64}") is True
    assert app.last_flag == "flag{tui_god_mode_win}"
    assert app.handle_line("/quit") is False
