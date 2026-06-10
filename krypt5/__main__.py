"""`python -m krypt5` — launch the KRYPT TUI, or a one-shot with `-p`."""
from __future__ import annotations

import sys


def main():
    args = sys.argv[1:]
    if args and args[0] in ("-p", "--print"):
        # one-shot: `python -m krypt5 -p "question"` -> prints the answer, no TUI
        from .router import Router
        from .session import Conversation
        from .tui import SYSTEM_PROMPT
        prompt = " ".join(args[1:]) or sys.stdin.read()
        conv = Conversation(system=SYSTEM_PROMPT)
        conv.user(prompt)
        router = Router()
        text, brain = router.chat(conv.to_messages(), max_tokens=4096)
        sys.stdout.write(text + "\n")
        sys.stderr.write(f"[brain: {brain}]\n")
        return
    if args and args[0] in ("--brains", "brains"):
        from .router import Router
        for p, status in Router().roster():
            print(f"{p.name:16} {status:14} {p.model}")
        return
    if args and args[0] == "solve":
        return _solve_cli(args[1:])
    if args and args[0] == "plan":
        return _plan_cli(args[1:])
    if args and args[0] == "eval":
        return _eval_cli(args[1:])
    if args and args[0] == "memory":
        return _memory_cli(args[1:])
    if args and args[0] == "dashboard":
        return _dashboard_cli(args[1:])
    if args and args[0] == "mcp":
        return _mcp_cli(args[1:])
    if args and args[0] == "campaign":
        return _campaign_cli(args[1:])
    if args and args[0] == "--simple":
        from .tui import run
        return run()
    # full-screen app in a real terminal; simple REPL when piped/no TTY
    if sys.stdout.isatty() and sys.stdin.isatty():
        try:
            from .app import run
            return run()
        except Exception as e:
            print(f"[krypt] full-screen UI failed ({e}); falling back to simple mode")
    from .tui import run
    run()


def _campaign_cli(args):
    """krypt campaign <url> [--token T] [--cookie C] [--max N] [--concurrency K] [--mcp]"""
    from .router import Router
    from .campaign import run_campaign
    from .scoreboard import load_creds
    creds = load_creds()
    url = args[0] if args and not args[0].startswith("-") else creds.get("url")
    if not url:
        print("usage: krypt campaign <url> [--token T] [--cookie C] [--max N] [--mcp]")
        print("  or set CTFD_URL / CTFD_TOKEN (or CTF_COOKIE) in ~/.config/krypt/keys.env")
        return

    def opt(name, default=None):
        return args[args.index(name) + 1] if name in args else default
    token = opt("--token", creds.get("token"))
    cookie = opt("--cookie", creds.get("cookie"))
    max_ch = int(opt("--max", 0))
    conc = int(opt("--concurrency", 2))
    hub = None
    if "--mcp" in args:
        from .mcp_hub import MCPHub
        print("[krypt] connecting MCP …")
        hub = MCPHub()
    router = Router()
    print(f"[krypt] campaign → {url}")
    try:
        rep = run_campaign(url, router, token=token, cookie=cookie, max_ch=max_ch,
                           concurrency=conc, hub=hub,
                           on_event=lambda k, d: print(f"  [{k}] {d}"))
        print("\n" + rep.summary())
    except Exception as e:
        print(f"[campaign error] {e}")
    finally:
        if hub:
            hub.shutdown()


def _mcp_cli(args):
    """krypt mcp [status|up]"""
    import os
    sub = args[0] if args else "status"
    if sub == "up":
        import subprocess
        script = os.path.expanduser("~/tools/hexstrike-ai/start-hexstrike.sh")
        print(f"[krypt] starting hexstrike backend: {script}")
        subprocess.Popen(["bash", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("[krypt] launched in background (port 8889). Re-run: krypt mcp status")
        return
    from .mcp_hub import MCPHub
    hub = MCPHub()
    if hub.active:
        for srv, tools in hub.tool_index().items():
            print(f"● {srv}: {len(tools)} tools")
            print(f"  {', '.join(tools[:16])}…")
    else:
        print(f"no MCP servers connected: {hub.errors}")
        print("start the backend: krypt mcp up")
    hub.shutdown()


def _solve_cli(args):
    """krypt solve <dir> [--brain NAME] [--agy] [--prefix flag] [--steps N]"""
    import os
    from .router import Router
    from .agent import solve
    if not args:
        print("usage: krypt solve <dir> [--brain NAME] [--agy] [--prefix flag]")
        return
    path = os.path.expanduser(args[0])
    brain = None
    prefix = ""
    steps = 16
    if "--agy" in args:
        brain = "agy-hydrogen"
    if "--brain" in args:
        brain = args[args.index("--brain") + 1]
    if "--prefix" in args:
        prefix = args[args.index("--prefix") + 1]
    if "--steps" in args:
        steps = int(args[args.index("--steps") + 1])
    if not os.path.exists(path):
        print(f"no such path: {path}")
        return
    router = Router()
    if brain and not router.pin(brain):
        print(f"no brain '{brain}' — try: krypt --brains")
        return
    hub = None
    if "--mcp" in args:
        from .mcp_hub import MCPHub
        print("[krypt] connecting MCP hub …")
        hub = MCPHub()
        if hub.active:
            print(f"[krypt] MCP: {sum(len(v) for v in hub.tool_index().values())} tools "
                  f"across {', '.join(hub.tool_index())}")
        else:
            print(f"[krypt] MCP: no servers connected ({hub.errors})")
    print(f"[krypt] solving {path}" + (f" with {brain}" if brain else "") + " …")
    res = solve("Recover the flag from these files.", path, router,
                expect_prefix=prefix, max_steps=steps, hub=hub,
                on_event=lambda k, d: print(f"  {k}: {d}"))
    if hub:
        hub.shutdown()
    print()
    if res.solved:
        print(f"FLAG: {res.flag}")
        print(f"[method={res.method} brains={','.join(res.brains_used) or '-'} steps={res.steps}]")
    else:
        print(f"[no flag after {res.steps} steps — retry: krypt solve {args[0]} --agy]")


def _ensure_hexstrike(port: int = 8889, wait: float = 6.0):
    """Start the hexstrike backend if its port is down, so MCP pwn/rev/forensics
    tools are live. Best-effort and non-blocking beyond a short readiness wait."""
    import os
    import socket
    import subprocess
    import time

    def up():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            return False
    if up():
        return
    script = os.path.expanduser("~/tools/hexstrike-ai/start-hexstrike.sh")
    if not os.path.exists(script):
        return
    print("[krypt] hexstrike backend down — starting it …")
    try:
        subprocess.Popen(["bash", script], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except Exception:
        return
    t0 = time.time()
    while time.time() - t0 < wait:
        if up():
            print(f"[krypt] hexstrike up on :{port}")
            return
        time.sleep(0.5)


def _plan_cli(args):
    """krypt plan <dir> [--prefix flag] [--attempts N] [--steps N] [--mcp]

    Planner-directed solve: a persistent planner delegates to specialist executors,
    carries evidence between attempts, escalates the brain on stagnation, pivots the
    category when a domain dead-ends, and VERIFIES the flag was derived from evidence
    before accepting it. Best for multi-step challenges (crypto chains, rev→pwn).
    """
    import os
    from .router import Router
    from .planner import run as plan_run
    if not args or args[0].startswith("-"):
        print("usage: krypt plan <dir> [--prefix flag] [--attempts N] [--steps N] [--mcp]")
        return
    path = os.path.expanduser(args[0])
    if not os.path.exists(path):
        print(f"no such path: {path}")
        return

    def opt(name, default):
        return args[args.index(name) + 1] if name in args else default
    prefix = opt("--prefix", "")
    attempts = int(opt("--attempts", 6))
    steps = int(opt("--steps", 8))
    # MCP is ON by default for the planner (full toolset from step 1); --no-mcp opts out
    hub = None
    if "--no-mcp" not in args:
        _ensure_hexstrike()
        from .mcp_hub import MCPHub
        print("[krypt] connecting MCP hub …")
        hub = MCPHub()
        if hub.active:
            n = sum(len(v) for v in hub.tool_index().values())
            print(f"[krypt] MCP: {n} tools across {', '.join(hub.tool_index())}")
        else:
            print(f"[krypt] MCP: no servers connected ({getattr(hub,'errors',{})}) — "
                  "solving with deterministic + bash/python only")
    router = Router()
    # persistent memory on by default (recall prior techniques + instant resume)
    mem = None
    if "--no-memory" not in args:
        from .memory import Memory
        mem = Memory()
    print(f"[krypt] planner solving {path} …")
    res = plan_run("Recover the flag from these files.", path, router,
                   expect_prefix=prefix, max_attempts=attempts,
                   steps_per_attempt=steps, hub=hub, memory=mem,
                   on_event=lambda k, d="": print(f"  {k}: {d}"))
    if hub:
        hub.shutdown()
    if mem:
        mem.close()
    print()
    if res.solved:
        print(f"FLAG: {res.flag}")
        print(f"[verified={res.verified} method={res.method} attempts={res.attempts}]")
    else:
        print(f"[no verified flag after {res.attempts} attempts]")
        print("evidence gathered:")
        for c in res.state.cards[-4:]:
            print("  " + c.render().replace("\n", "\n  "))


def _eval_cli(args):
    """krypt eval [--brain NAME] [--mcp] [--seed N] — compare architectures A–E."""
    from .eval import run_eval, format_report
    def opt(n, d=None):
        return args[args.index(n) + 1] if n in args else d
    brain = opt("--brain")
    seed = int(opt("--seed", 0))
    offline = "--llm" not in args          # offline by default; --llm exercises brains
    hub = None
    if "--mcp" in args:
        _ensure_hexstrike()
        from .mcp_hub import MCPHub
        hub = MCPHub()
    mode = "with live brains" if not offline else "offline (deterministic layer)"
    print(f"[krypt] running evaluation (A–E) {mode} on fresh synthetic challenges …\n")
    rep = run_eval(brain=brain, hub=hub, seed=seed, offline=offline)
    print(format_report(rep))
    print(f"\n[saved → ~/.config/krypt/eval/latest.json]")
    if hub:
        hub.shutdown()


def _memory_cli(args):
    """krypt memory [stats|search <q>] — inspect the persistent memory store."""
    from .memory import Memory
    m = Memory()
    sub = args[0] if args else "stats"
    if sub == "search":
        q = " ".join(args[1:])
        for hit in m.search(q):
            print("•", hit)
    else:
        s = m.stats()
        print(f"episodic: {s['episodic']}  solved: {s['solved']}  "
              f"procedural: {s['procedural']}  semantic: {s['semantic']}")
        if s["top"]:
            print("top techniques:")
            for t in s["top"]:
                print(f"  {t['category']:10} {t['technique']:16} ×{t['wins']}")
    m.close()


def _dashboard_cli(args):
    """krypt dashboard [--port N] — launch the SOC web console."""
    from . import dashboard
    def opt(n, d):
        return args[args.index(n) + 1] if n in args else d
    dashboard.run(port=int(opt("--port", 7979)))


if __name__ == "__main__":
    main()
