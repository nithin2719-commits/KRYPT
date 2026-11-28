"""God-mode v4 tests: fair-play (no-hints) policy, brain routing, knowledge
retrieval, and the campaign engine's pure orchestration logic."""
import pytest

from ctfsolver import policy, scoreboard, knowledge, brain
from ctfsolver.campaign import Campaign, _pick_target


# --------------------------------------------------------------------------
# The hard rule: KRYPT never unlocks, buys, or reads a hint.
# --------------------------------------------------------------------------
class TestNoHintsPolicy:
    def test_no_hints_is_hardcoded_true(self):
        assert policy.NO_HINTS is True

    @pytest.mark.parametrize("url,method", [
        ("https://ctf.example/api/v1/unlocks", "POST"),
        ("https://ctf.example/api/v1/hints/5", "GET"),
        ("https://ctf.example/api/v1/hints/5", "POST"),
        ("https://ctf.example/hints/9", "GET"),
        ("https://ctf.example/unlock_hint", "POST"),
    ])
    def test_hint_endpoints_blocked(self, url, method):
        with pytest.raises(policy.HintPolicyViolation):
            policy.assert_fairplay(url, method)

    @pytest.mark.parametrize("url,method", [
        ("https://ctf.example/api/v1/challenges", "GET"),
        ("https://ctf.example/api/v1/challenges/attempt", "POST"),
        ("https://ctf.example/api/v1/users/me", "GET"),
        ("https://ctf.example/files/chall.zip", "GET"),
    ])
    def test_normal_endpoints_allowed(self, url, method):
        policy.assert_fairplay(url, method)  # must not raise

    def test_hint_purchase_in_body_blocked(self):
        with pytest.raises(policy.HintPolicyViolation):
            policy.assert_fairplay("https://ctf.example/api/v1/generic", "POST",
                                   {"target": 3, "type": "hints"})

    def test_scrub_strips_hint_content(self):
        detail = {"name": "c", "description": "desc",
                  "hints": [{"content": "the password is swordfish", "cost": 50},
                            {"content": "use xor", "cost": 100}]}
        s = policy.scrub_challenge_detail(detail)
        assert "hints" not in s
        assert s["hints_available"] == 2
        assert s["hints_used"] is False
        assert "swordfish" not in str(s)

    def test_scoreboard_http_layer_enforces_policy(self):
        # The HTTP chokepoint must refuse a hint request before any network I/O.
        with pytest.raises(policy.HintPolicyViolation):
            scoreboard._http_request("https://ctf.example/api/v1/unlocks", "POST",
                                     body={"target": 1, "type": "hints"})


# --------------------------------------------------------------------------
# Brain: capability-aware model routing + status snapshot.
# --------------------------------------------------------------------------
class TestBrainRouting:
    def test_match_model_prefers_capability(self):
        avail = ["qwen2.5-coder:7b", "deepseek-r1:32b", "llama3.2-vision:11b",
                 "WhiteRabbitNeo/WhiteRabbitNeo-V3-7B:latest", "qwen3-vl:8b"]
        assert "deepseek-r1" in brain._match_model(avail, "reason").lower()
        assert "vision" in brain._match_model(avail, "vision").lower() or \
               "vl" in brain._match_model(avail, "vision").lower()
        exploit = brain._match_model(avail, "exploit").lower()
        assert "whiterabbit" in exploit or "deepseek" in exploit

    def test_match_model_falls_back_to_any(self):
        assert brain._match_model(["only-model:latest"], "reason") == "only-model:latest"
        assert brain._match_model([], "reason") is None

    def test_status_shape(self):
        st = brain.get_brain().status()
        for key in ("agx", "ollama", "anthropic", "agent_cli"):
            assert key in st


# --------------------------------------------------------------------------
# Knowledge retrieval (RAG priors for the brain).
# --------------------------------------------------------------------------
class TestKnowledge:
    def test_available_and_crypto_rsa(self):
        if not knowledge.available():
            pytest.skip("no skill library installed")
        txt = knowledge.retrieve("crypto", "RSA small exponent cube root attack")
        assert txt and "rsa" in txt.lower()

    def test_unknown_category_is_safe(self):
        assert isinstance(knowledge.retrieve("does-not-exist", "x"), str)


# --------------------------------------------------------------------------
# Campaign: pure orchestration logic (no network).
# --------------------------------------------------------------------------
class TestCampaignLogic:
    def _camp(self, **kw):
        return Campaign("https://ctf.example", token="t", **kw)

    def test_easy_first_ordering(self):
        c = self._camp(strategy="easy-first")
        challs = [
            {"id": "1", "name": "hard", "value": 500, "solves": 2, "solved": False},
            {"id": "2", "name": "easy", "value": 50, "solves": 90, "solved": False},
            {"id": "3", "name": "done", "value": 10, "solves": 99, "solved": True},
            {"id": "4", "name": "mid", "value": 200, "solves": 20, "solved": False},
        ]
        order = [c_["id"] for c_ in c._order(challs)]
        assert order == ["2", "4", "1"]  # solved one excluded, ascending points

    def test_high_points_ordering(self):
        c = self._camp(strategy="high-points")
        challs = [{"id": "1", "value": 100, "solves": 1, "solved": False},
                  {"id": "2", "value": 500, "solves": 1, "solved": False}]
        assert [x["id"] for x in c._order(challs)] == ["2", "1"]

    def test_category_filter(self):
        c = self._camp(categories=["web"])
        challs = [{"id": "1", "category": "web", "value": 100, "solves": 1, "solved": False},
                  {"id": "2", "category": "pwn", "value": 100, "solves": 1, "solved": False}]
        assert [x["id"] for x in c._order(challs)] == ["1"]

    def test_already_solved_from_state_excluded(self):
        c = self._camp()
        c.state["solved"]["7"] = {"name": "x"}
        challs = [{"id": "7", "value": 100, "solves": 1, "solved": False},
                  {"id": "8", "value": 100, "solves": 1, "solved": False}]
        assert [x["id"] for x in c._order(challs)] == ["8"]

    def test_pick_target_prefers_archive_file(self):
        detail = {"connection_info": "", "description": ""}
        assert _pick_target(detail, ["/w/readme.txt", "/w/chall.zip"]).endswith("chall.zip")

    def test_pick_target_parses_netcat(self):
        detail = {"connection_info": "nc chall.ctf.io 1337", "description": ""}
        assert _pick_target(detail, []) == "chall.ctf.io:1337"

    def test_pick_target_parses_url(self):
        detail = {"connection_info": "", "description": "visit http://web.ctf.io:8080/login"}
        assert _pick_target(detail, []) == "http://web.ctf.io:8080/login"


# --------------------------------------------------------------------------
# CRC32 solver: preimage, multi-chunk recovery, exact forging.
# --------------------------------------------------------------------------
class TestCRCSolver:
    def _mod(self):
        from ctfsolver.solvers import crc_solve
        return crc_solve

    def test_preimage_brute(self):
        C = self._mod()
        s = "Ab7"
        assert C.crc32_brute(C.crc32(s.encode()), max_len=3, budget=10) == s

    def test_multichunk_flag_recovery(self):
        C = self._mod()
        flag = "flag{hi}"
        crcs = [C.crc32(flag[i:i + 2].encode()) for i in range(0, len(flag), 2)]
        text = "crc " + " ".join(f"0x{c:08x}" for c in crcs)
        res = C._solve_impl(text, flag_format=r"flag\{[^}]*\}")
        assert any(f["flag"] == flag for f in res["flags"])

    def test_forge_is_verified(self):
        C = self._mod()
        patch = C.crc32_forge(b"anchor-data", 0x12345678)
        assert patch is not None and C.crc32(b"anchor-data" + patch) == 0x12345678

    def test_registered(self):
        from ctfsolver.solvers import registry
        registry.register_builtin_solvers()
        import importlib
        importlib.import_module("ctfsolver.solvers.crc_solve")
        assert "crc32_solver" in {s.name for s in registry._REGISTRY.values()}


# --------------------------------------------------------------------------
# False-flag guard: KRYPT must never submit random decoded junk as a flag.
# --------------------------------------------------------------------------
class TestFalseFlagGuard:
    def _g(self):
        from ctfsolver.god import GodSolver
        return GodSolver()

    def _clean(self, cands, fmt=""):
        g = self._g()
        return [r["flag"] for r in g._clean_flag_candidates([{"flag": c} for c in cands], fmt)]

    def test_accepts_known_wrappers(self):
        got = self._clean(["flag{real_one}", "CTF{abc}", "picoCTF{x_y}", "HTB{z3ro}", "key{k3y_1}"])
        assert set(got) == {"flag{real_one}", "CTF{abc}", "picoCTF{x_y}", "HTB{z3ro}", "key{k3y_1}"}

    def test_rejects_random_decoded_junk(self):
        # the exact class of false positives the operator reported
        junk = ["the{quick}", "struct{x_0}", "dict{key_1}", "div{margin_0}",
                "Xy{noise}", "MAX{BUF_SIZE}", "a{bc}", "func{return_0}",
                "key{pgaf }", "weird{a b c}"]  # brute/decoder noise
        assert self._clean(junk) == []

    def test_custom_format_requires_declaration(self):
        # a lowercase custom wrapper is accepted ONLY when its format is declared
        assert self._clean(["sun{flagflag}"]) == []
        assert self._clean(["sun{flagflag}", "the{quick}"], fmt=r"sun\{[^}]+\}") == ["sun{flagflag}"]
