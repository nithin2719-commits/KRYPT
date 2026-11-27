"""Tests for planner, error recovery, verification, AST-hardened Z3, and baseline-diffed SSTI."""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from ctfsolver.planner import (
    build_plan,
    execute_with_recovery,
    profile_challenge,
    verify_flag_candidate,
)
from ctfsolver.solvers import jwt_web, z3_solve


def test_z3_blocks_code_injection_and_solves_safe_expr():
    evil = z3_solve.parse_and_solve(["().__class__.__bases__[0] == 0", "flag[0] == 65"])
    # evil expression is rejected while safe expression still adds constraint or fails cleanly
    assert evil["solved"] is False or evil.get("constraints_count", 0) == 1

    pure_evil = z3_solve.parse_and_solve(["__import__('os').system('echo pwn') == 0", "flag[0] == 65"])
    assert pure_evil["constraints_count"] == 1

    good = z3_solve.parse_and_solve(
        ["flag[0] ^ 0x10 == 0x7a", "flag[1] == 0x6b"],
        flag_format=r"krypt\{[^}]+\}",
    )
    assert good["solved"] is True
    assert good["flag"].startswith("krypt{")


def test_planner_profile_and_plan_generation(tmp_path):
    rsa_txt = tmp_path / "rsa.txt"
    rsa_txt.write_text("n = 123456789\ne = 3\nc = 987654\n")
    prof = profile_challenge(str(rsa_txt), briefing="Flag format is custom{...}")
    assert prof.category == "crypto"
    assert "rsa_params" in prof.cues
    assert "custom" in prof.flag_format

    plan = build_plan(str(rsa_txt), briefing="Flag format is custom{...}")
    assert "rsa_attacks" in plan.selected_solvers
    assert any(st.tier == "tier1_instant" for st in plan.steps)
    assert "Profile:" in plan.summary()


def test_execute_with_recovery_retries_and_fallback():
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] < 2:
            raise RuntimeError("transient network glitch")
        return "ok-after-retry"

    res, trace = execute_with_recovery(flaky, retries=2, backoff=0.01, step_name="flaky")
    assert res == "ok-after-retry"
    assert trace["ok"] is True
    assert trace["attempts"] == 2
    assert trace["used_fallback"] is False

    def always_fail():
        raise ValueError("broken")

    res2, trace2 = execute_with_recovery(
        always_fail, retries=1, backoff=0.01, fallback_fn=lambda: "fallback-ok", step_name="fb"
    )
    assert res2 == "fallback-ok"
    assert trace2["ok"] is True
    assert trace2["used_fallback"] is True


def test_verify_flag_candidate_rejects_placeholders_and_checks_format():
    bad = verify_flag_candidate({"flag": "flag{placeholder}", "confidence": 90})
    assert bad["verified"] is False

    mismatch = verify_flag_candidate({"flag": "flag{abc123}", "confidence": 90}, flag_format=r"CTF\{[^}]+\}")
    assert mismatch["verified"] is False

    good = verify_flag_candidate({"flag": "'CTF{real_flag_99}'.", "confidence": 0.92}, flag_format=r"CTF\{[^}]+\}")
    assert good["verified"] is True
    assert good["flag"] == "CTF{real_flag_99}"
    assert good["confidence"] == 92


def test_ssti_baseline_diff_avoids_49_false_positive():
    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            q = parse_qs(urlparse(self.path).query).get("name", [""])[0]
            body = "<html><body>User #49 profile: " + q + "</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode())

    srv = HTTPServer(("127.0.0.1", 0), _H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/?name=alice"
        res = jwt_web.probe_ssti_sqli(url, timeout=2)
        assert "[SSTI]" not in res["output"]
    finally:
        srv.shutdown()
        srv.server_close()
