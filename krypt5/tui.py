"""KRYPT TUI — a clean, Claude-style terminal chat + solver over the brain router.

Calm palette (no orange/black), minimal chrome. Attach files/images, chat, or
point it at a challenge with /solve. Failover between brains is shown subtly.
"""
from __future__ import annotations

import sys

from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .config import ensure_config_scaffold
from .router import Router
from .session import Conversation

# calm, Claude-ish palette — soft blue accent, muted greys
# monochrome — black & white
A = "#ffffff"      # accent (bright white)
OK = "#ffffff"     # ready / success
WARN = "#dddddd"   # cooldown
ERR = "#bdbdbd"    # error
DIM = "#7a7a7a"    # muted grey
TXT = "#e6e6e6"    # body text
MARK = "✦"

console = Console()

SYSTEM_PROMPT = (
    "You are KRYPT, an elite CTF-solving assistant (pwn, rev, web, crypto, "
    "forensics, stego, misc). Be concrete and fast. When given files or data, "
    "analyse them directly, show the exact commands/code to run, and drive toward "
    "the flag. Flags usually look like name{...}. Never read or buy paid hints."
)

HELP = f"""[{A}]commands[/]
  [{OK}]drag a file/folder onto the window[/] [{DIM}]→ auto-solve & print the flag[/]
  [{TXT}]/solve <dir>[/]     crack a challenge folder (add [{TXT}]--mcp[/] for tools, [{TXT}]--agy[/] for Gemini Hydrogen)
  [{TXT}]/mcp[/]             show connected MCP servers + tools
  [{TXT}]/brains[/]          show the brain stack and status
  [{TXT}]/model <name>[/]    force one brain (e.g. /model agy-hydrogen); /model auto to restore failover
  [{TXT}]/add <path>[/]      attach a file   ·   [{TXT}]/img <path>[/]  attach an image
  [{TXT}]/system <text>[/]   set the system prompt   ·   [{TXT}]/reset[/]  clear the chat
  [{TXT}]/help[/]  ·  [{TXT}]/quit[/]
[{DIM}]anything else is a message to KRYPT.[/]"""


def _roster_table(router: Router) -> Table:
    t = Table(show_header=True, header_style=DIM, box=None, pad_edge=False, padding=(0, 2, 0, 0))
    t.add_column("brain", style=TXT)
    t.add_column("model", style=DIM)
    t.add_column("status")
    for p, status in router.roster():
        head = status.split()[0]
        col = {"ready": OK, "cooldown": WARN, "no-key": DIM, "off": DIM, "disabled": ERR}.get(head, DIM)
        dot = "●" if head == "ready" else "○"
        pin = f"  [{A}]pinned[/]" if router.pinned == p.name else ""
        t.add_row(f"[{col}]{dot}[/] {p.name}{pin}", p.model or "—", f"[{col}]{status}[/]")
    return t


def _welcome(router: Router):
    ready = [p.name for p, s in router.roster() if s == "ready"]
    shown = ", ".join(ready[:4]) + (f"  [dim]+{len(ready) - 4}[/]" if len(ready) > 4 else "")
    body = Group(
        Text.from_markup(f"[bold {A}]{MARK} KRYPT[/]  [{DIM}]multi-brain CTF solver[/]  [{DIM}]v{__version__}[/]"),
        Text(""),
        Text.from_markup(f"[{DIM}]⬦ drag a challenge file onto this window[/] [{TXT}]→ it auto-solves & prints the flag[/]"),
        Text.from_markup(f"[{DIM}]⬦ or:[/] [{TXT}]/solve <dir>[/] [{DIM}]·[/] [{TXT}]--mcp[/] [{DIM}]for 150 tools ·[/] [{TXT}]--agy[/] [{DIM}]for Gemini Hydrogen[/]"),
        Text(""),
        Text.from_markup(f"[{DIM}]brains[/] [{OK}]●[/] {shown or '[yellow]none — start ollama[/]'}"),
    )
    console.print(Panel(body, border_style=A, padding=(1, 3), title=f"[{DIM}]welcome[/]",
                        title_align="left", width=78))
    console.print()


_PATH_EXT = (r"zip|rar|7z|tar|gz|tgz|tar\.gz|bz2|xz|png|jpg|jpeg|gif|bmp|webp|svg|"
             r"wav|mp3|flac|ogg|mp4|txt|md|pdf|docx?|xlsx?|pptx?|pcap|pcapng|bin|"
             r"elf|exe|dll|so|img|iso|raw|vmem|mem|dmp|jar|apk|class|pyc|py|c|cpp|"
             r"js|html?|enc|b64|hex|key|pem|gpg|kdbx|json|xml|csv|sql|db|sqlite3?")
_PATH_RE = __import__("re").compile(r"((?:~|/)[^\n\r]*?\.(?:" + _PATH_EXT + r"))", __import__("re").I)


def extract_local_paths(text: str) -> list[str]:
    """Find existing local file paths embedded in a message (handles spaces, e.g.
    '/home/nithin/Downloads/The_List (3).zip'). This lets a pasted challenge that
    references a file auto-solve on Enter."""
    import os
    out = []
    for m in _PATH_RE.finditer(text or ""):
        cand = m.group(1).strip().strip("'\"")
        p = os.path.expanduser(cand)
        if os.path.exists(p):
            if p not in out:
                out.append(p)
            continue
        # the regex may have grabbed leading words before the real path — trim
        # from the left at whitespace boundaries until an existing path is found
        parts = cand.split(" ")
        for i in range(1, len(parts)):
            sub = os.path.expanduser(" ".join(parts[i:]))
            if (sub.startswith("/") or sub.startswith(os.path.expanduser("~"))) and os.path.exists(sub):
                if sub not in out:
                    out.append(sub)
                break
    return out


def _dropped_paths(line: str) -> list[str]:
    """If the line is purely dragged-in file path(s), return them (else [])."""
    import os
    import shlex
    s = line.strip()
    if not s or s.startswith("/") and not os.path.exists(os.path.expanduser(s.split()[0])):
        # a slash-command (not an absolute path that exists)
        if s.startswith("/") and " " in s and s.split()[0] in (
                "/solve", "/add", "/img", "/model", "/system", "/mcp", "/help",
                "/brains", "/reset", "/quit"):
            return []
    try:
        parts = shlex.split(s)
    except ValueError:
        parts = [s.strip("'\"")]
    if not parts:
        return []
    paths = [os.path.expanduser(p) for p in parts]
    if all(os.path.exists(p) for p in paths):
        return paths
    return []


import re as _re


def detect_flag_format(text: str) -> str:
    """Pull the flag's prefix out of a pasted challenge. Prefer an explicit
    'Format: NAME{}' declaration (the authoritative spec) over any filled NAME{...}
    in the body — that filled one is often a decoy (e.g. CTF{NOT_THE_REAL_FLAG})."""
    for pat in (r"[Ff]ormat[^A-Za-z0-9]{0,6}([A-Za-z0-9_]{2,15})\s*\{\s*\}",
                r"\b([A-Za-z0-9_]{2,15})\s*\{\s*\}",          # empty braces = a spec
                r"\b([A-Za-z0-9_]{2,15})\{[^}\r\n]{1,60}\}"):  # last resort: a filled one
        m = _re.search(pat, text or "")
        if m:
            return m.group(1)
    return ""


_CHAL_KW = ("cipher", "ciphertext", "encoded", "encode", "decode", "decrypt", "flag",
            "base64", "base32", "hex", "xor", "vigen", "caesar", "rsa", "payload",
            "ransom", "transmission", "fragment", "challenge", "rot13", "morse",
            "exploit", "pcap", "forensic", "stego", "steg", "pwn", "reverse")


def looks_like_challenge(text: str) -> bool:
    """True when a no-path paste should be auto-classified and SOLVED rather than sent
    to chat. Conservative so ordinary questions ('what is RSA?') stay chat: it fires on
    a flag-format spec, a long encoded blob, or a substantial multi-line paste with
    challenge vocabulary."""
    t = (text or "").strip()
    if len(t) < 40 or t.startswith("/"):
        return False
    low = t.lower()
    nlines = t.count("\n")
    # explicit flag format present -> it's a challenge
    if _re.search(r"\b[A-Za-z0-9_]{2,15}\s*\{[^}\r\n]{0,60}\}", t):
        return True
    # a long base64/hex blob (the raw ciphertext dumped in)
    if _re.search(r"[A-Za-z0-9+/]{40,}={0,2}", t) or _re.search(r"\b[A-Fa-f0-9]{32,}\b", t):
        return True
    # a question is chat, even if long and keyword-y
    if nlines == 0 and t.endswith("?"):
        return False
    kw = sum(1 for k in _CHAL_KW if k in low)
    if nlines >= 2 and kw >= 1:
        return True
    if nlines >= 5 and len(t) > 240:          # a big structured paste is a challenge
        return True
    return False


def _drag_solve(router: Router, ctx: dict, paths: list[str]):
    """Copy dropped file(s) into a workdir and solve — the headline feature."""
    import shutil
    import tempfile
    from pathlib import Path
    from .agent import solve
    if len(paths) == 1 and Path(paths[0]).is_dir():
        workdir = paths[0]
    else:
        workdir = tempfile.mkdtemp(prefix="krypt_drop_")
        for p in paths:
            pp = Path(p)
            try:
                if pp.is_dir():
                    shutil.copytree(pp, Path(workdir) / pp.name, dirs_exist_ok=True)
                else:
                    shutil.copy2(pp, workdir)
            except Exception as e:
                console.print(f"[{ERR}]could not copy {pp.name}: {e}[/]")
    names = ", ".join(Path(p).name for p in paths)
    console.print(f"[{A}]{MARK} dropped:[/] [{TXT}]{names}[/] [{DIM}]— solving…[/]")

    def ev(kind, detail):
        tag = {"auto-win": OK, "ladder-win": OK, "flag": OK, "giveup": ERR,
               "filtered": WARN, "exhausted": ERR}.get(kind, DIM)
        console.print(f"  [{tag}]{kind}[/] [{DIM}]{detail}[/]")

    res = solve("Recover the flag from these files.", workdir, router,
                on_event=ev, hub=ctx.get("hub"))
    console.print()
    if res.solved:
        console.print(Panel(Text.from_markup(f"[bold {OK}]{res.flag}[/]"), title=f"[{OK}]flag[/]",
                            subtitle=f"[{DIM}]via {res.method}"
                            f"{' · ' + ','.join(res.brains_used) if res.brains_used else ''}[/]",
                            border_style=OK, expand=False))
    else:
        console.print(f"[{ERR}]no flag after {res.steps} steps[/] "
                      f"[{DIM}]— retry harder: drag again after `/model agy-hydrogen`[/]")
    console.print()


def _solve_text(router: Router, ctx: dict, text: str):
    """A pasted CTF challenge with no file: write it to a workdir, classify, and solve
    through the planner — streaming progress. Flag format is read from the prompt."""
    import tempfile
    import re
    from pathlib import Path
    from .planner import run as plan_run
    workdir = tempfile.mkdtemp(prefix="krypt_paste_")
    (Path(workdir) / "challenge.txt").write_text(text)
    prefix = detect_flag_format(text)
    console.print(f"[{A}]{MARK} pasted challenge[/] [{DIM}]({len(text)} chars) — classifying & solving"
                  + (f" · format {prefix}{{…}}" if prefix else "") + "[/]")

    def ev(kind, detail=""):
        tag = {"plan-verified": OK, "plan-resume": OK, "flag": OK,
               "plan-classify": A, "plan-giveup": ERR, "exhausted": ERR}.get(kind, DIM)
        console.print(f"  [{tag}]{kind}[/] [{DIM}]{detail}[/]")

    kw = {"expect_prefix": prefix}
    if prefix:
        kw["flag_pattern"] = re.escape(prefix) + r"\{[^}\r\n]{1,160}\}"
    res = plan_run(text.strip(), workdir, router, hub=ctx.get("hub"), on_event=ev, **kw)
    console.print()
    if res.solved:
        console.print(Panel(Text.from_markup(f"[bold {OK}]{res.flag}[/]"), title=f"[{OK}]flag[/]",
                            subtitle=f"[{DIM}]via {res.method}[/]", border_style=OK, expand=False))
    else:
        console.print(f"[{ERR}]no verified flag after {res.attempts} attempts[/] "
                      f"[{DIM}]— paste again after `/model agy-hydrogen`[/]")
    console.print()


def _make_handlers(state: dict):
    def notify(event: str, name: str, detail: str):
        if event == "try":
            state["label"], state["started"] = detail or name, False
        elif event == "fail":
            if state.get("started"):
                console.print()
            console.print(f"[{DIM}]↳ {name} unavailable · switching[/]")
            state["started"] = False
        elif event == "exhausted":
            console.print(f"[{ERR}]no brain could answer[/] [{DIM}]({detail})[/]")

    def on_token(piece: str):
        if not state.get("started"):
            console.print(f"[bold {A}]{MARK} krypt[/] [{DIM}]· {state.get('label','')}[/]")
            state["started"] = True
        sys.stdout.write(piece)
        sys.stdout.flush()

    return notify, on_token


def _get_hub(ctx: dict):
    if ctx.get("hub") is None:
        from .mcp_hub import MCPHub
        console.print(f"[{DIM}]connecting MCP hub …[/]")
        ctx["hub"] = MCPHub()
    return ctx["hub"]


def _do_solve(router: Router, arg: str, ctx: dict):
    from pathlib import Path
    from .agent import solve
    parts = arg.split()
    if not parts:
        console.print(f"[{WARN}]usage: /solve <dir> [--mcp] [--brain <name>] [--prefix flag][/]")
        return
    path = parts[0]
    brain = "agy-hydrogen" if "--agy" in parts else None
    prefix = ""
    if "--brain" in parts:
        brain = parts[parts.index("--brain") + 1]
    if "--prefix" in parts:
        prefix = parts[parts.index("--prefix") + 1]
    if not Path(path).expanduser().exists():
        console.print(f"[{ERR}]no such path: {path}[/]")
        return
    if brain and not router.pin(brain):
        console.print(f"[{ERR}]no brain '{brain}'[/]")
        return
    hub = _get_hub(ctx) if "--mcp" in parts else None

    console.print(f"[{DIM}]solving [{TXT}]{path}[/] …[/]")

    def ev(kind, detail):
        tag = {"auto-win": OK, "ladder-win": OK, "flag": OK, "giveup": ERR,
               "filtered": WARN, "exhausted": ERR}.get(kind, DIM)
        console.print(f"  [{tag}]{kind}[/] [{DIM}]{detail}[/]")

    res = solve("Recover the flag from these files.", str(Path(path).expanduser()),
                router, expect_prefix=prefix, on_event=ev, hub=hub)
    if brain:
        router.pin(None)
    console.print()
    if res.solved:
        console.print(Panel(Text.from_markup(f"[bold {OK}]{res.flag}[/]"),
                            title=f"[{OK}]flag[/]", subtitle=f"[{DIM}]via {res.method}"
                            f"{' · ' + ','.join(res.brains_used) if res.brains_used else ''}[/]",
                            border_style=OK, expand=False))
    else:
        console.print(f"[{ERR}]no flag after {res.steps} steps[/] [{DIM}]— try /solve {path} --brain agy-hydrogen[/]")
    console.print()


def run():
    ensure_config_scaffold()
    router = Router()
    conv = Conversation(system=SYSTEM_PROMPT)

    _welcome(router)
    ctx: dict = {}

    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.formatted_text import HTML
        from prompt_toolkit.history import FileHistory
        from prompt_toolkit.styles import Style
        from .config import CONFIG_DIR
        pt_style = Style.from_dict({
            "prompt": f"{A} bold",
            "bottom-toolbar": f"bg:#1e2030 {DIM}",
            "bt-accent": A, "bt-ok": OK,
        })

        def toolbar():
            n = sum(1 for _, s in router.roster() if s == "ready")
            pinned = router.pinned or "auto"
            mcp = "on" if (ctx.get("hub") and ctx["hub"].active) else "off"
            return HTML(f"  <bt-ok>⚡ {n} brains</bt-ok>  ·  brain: <bt-accent>{pinned}</bt-accent>"
                        f"  ·  mcp: {mcp}    drag a file to solve  ·  /solve  ·  /help  ·  /quit")

        sess = PromptSession(history=FileHistory(str(CONFIG_DIR / "history")),
                             style=pt_style, bottom_toolbar=toolbar)
        ask = lambda: sess.prompt(HTML(f'<prompt>{MARK} </prompt>'))
    except Exception:
        ask = lambda: input("> ")

    while True:
        try:
            line = ask().strip()
        except (EOFError, KeyboardInterrupt):
            if ctx.get("hub"):
                ctx["hub"].shutdown()
            console.print(f"[{DIM}]bye[/]")
            return
        if not line:
            continue

        # drag-and-drop: the line is just file path(s) → solve them
        dropped = _dropped_paths(line)
        if dropped:
            _drag_solve(router, ctx, dropped)
            continue

        if line.startswith("/"):
            cmd, _, arg = line[1:].partition(" ")
            cmd, arg = cmd.lower(), arg.strip()
            if cmd in ("quit", "exit", "q"):
                if ctx.get("hub"):
                    ctx["hub"].shutdown()
                console.print(f"[{DIM}]bye[/]"); return
            elif cmd in ("help", "h", "?"):
                console.print(HELP)
            elif cmd == "solve":
                _do_solve(router, arg, ctx)
            elif cmd == "mcp":
                hub = _get_hub(ctx)
                if hub.active:
                    for srv, tools in hub.tool_index().items():
                        console.print(f"[{OK}]● {srv}[/] [{DIM}]{len(tools)} tools[/]  "
                                      f"[{DIM}]{', '.join(tools[:10])}…[/]")
                else:
                    console.print(f"[{WARN}]no MCP servers connected[/] [{DIM}]{hub.errors}[/]")
                    console.print(f"[{DIM}]start hexstrike: ~/tools/hexstrike-ai/start-hexstrike.sh[/]")
            elif cmd in ("brains", "models") or (cmd == "model" and not arg):
                console.print(_roster_table(router))
            elif cmd == "model":
                if arg in ("auto", "off", "none"):
                    router.pin(None); console.print(f"[{DIM}]failover restored[/]")
                elif router.pin(arg):
                    console.print(f"[{A}]pinned → {arg}[/]")
                else:
                    console.print(f"[{ERR}]no brain '{arg}'[/] [{DIM}]— /brains[/]")
            elif cmd == "add":
                console.print(f"[{DIM}]{conv.add_file(arg)}[/]")
            elif cmd == "img":
                console.print(f"[{DIM}]{conv.add_image(arg)}[/]")
            elif cmd == "system":
                conv.system = arg; console.print(f"[{DIM}]system prompt set[/]")
            elif cmd == "reset":
                conv.reset(); console.print(f"[{DIM}]chat cleared[/]")
            else:
                console.print(f"[{ERR}]unknown /{cmd}[/] [{DIM}]— /help[/]")
            continue

        # a pasted path that references a file, or a pasted challenge → classify & solve
        paths = extract_local_paths(line)
        if paths:
            _drag_solve(router, ctx, paths)
            continue
        if looks_like_challenge(line):
            _solve_text(router, ctx, line)
            continue

        conv.user(line)
        state: dict = {}
        notify, on_token = _make_handlers(state)
        try:
            text, _ = router.chat(conv.to_messages(), on_token=on_token, notify=notify, max_tokens=4096)
            if not state.get("started") and text:
                console.print(f"[bold {A}]{MARK} krypt[/] [{DIM}]· {state.get('label','')}[/]")
                console.print(text)
            else:
                console.print()
            conv.assistant(text)
        except Exception as e:
            console.print(f"[{ERR}]{e}[/]")
            if conv.messages and conv.messages[-1]["role"] == "user":
                conv.messages.pop()
        console.print()


if __name__ == "__main__":
    run()
