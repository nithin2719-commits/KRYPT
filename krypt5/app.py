"""KRYPT full-screen TUI — a framed app like AGX / Claude Code.

Layout:  [ header bar ]
         [ transcript (framed, scrolls) ]
         [ input box (framed) ]
         [ status bar ]

On launch it brings every offline MCP server UP in the background (starts the
hexstrike backend if needed, connects KRYPT's hub) so MCP reads "on", and every
free brain is live. Drag a file onto the window → it auto-solves and prints the
flag right in the transcript.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import requests
from prompt_toolkit.application import Application
from prompt_toolkit.filters import Condition
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import ConditionalContainer, HSplit, Layout, Window
from prompt_toolkit.layout.dimension import Dimension as D
from prompt_toolkit.layout.controls import FormattedTextControl
from prompt_toolkit.styles import Style
from prompt_toolkit.widgets import Frame, TextArea

from . import __version__
from .agent import solve
from .config import ensure_config_scaffold
from .router import Router
from .session import Conversation
from .tui import (SYSTEM_PROMPT, _dropped_paths, extract_local_paths,
                  looks_like_challenge, detect_flag_format)

# monochrome — black & white, mono
WHITE = "#ffffff"   # primary / bright
TXT = "#e6e6e6"     # body text
GRN = "#cfcfcf"     # secondary light grey
CYAN = "#ffffff"    # accent = bright white
NEON = "#ffffff"    # primary = white
DIMG = "#7a7a7a"    # dim grey
ERR = "#bdbdbd"
WARN = "#dddddd"
BG = "#000000"      # black
PANEL = "#141414"
A, OK, DIM = WHITE, WHITE, DIMG

STYLE = Style.from_dict({
    "header": f"bg:{WHITE} #000000 bold",
    "header.dim": f"bg:{WHITE} #2a2a2a",
    "status": f"bg:{PANEL} {DIMG}",
    "status.key": f"bg:{PANEL} {WHITE} bold",
    "frame.border": "#5a5a5a",
    "frame.label": f"{TXT} bold",
    "transcript": f"{TXT} bg:{BG}",
    "input": f"{WHITE} bg:{BG} bold",
    "ok": WHITE, "err": ERR, "warn": WARN, "dim": DIMG, "accent": WHITE,
    "flag": f"{WHITE} bold",
    "logo": DIMG, "logo.hi": f"{WHITE} bold", "hero": f"bg:{BG}",
    "hero.head": f"{WHITE} bold", "hero.key": f"{TXT}", "hero.dim": DIMG,
    "hero.on": WHITE,
})

# big blocky KRYPT logo — 5 letters, 7 columns each (6 glyph + 1 gap)
LOGO = [
    "██  ██ █████  ██  ██ █████  ██████",
    "██ ██  ██  ██  ████  ██  ██   ██  ",
    "████   █████    ██   █████    ██  ",
    "██ ██  ██  ██   ██   ██       ██  ",
    "██  ██ ██  ██   ██   ██       ██  ",
]

HEX_START = os.path.expanduser("~/tools/hexstrike-ai/start-hexstrike.sh")


class KryptApp:
    def __init__(self):
        ensure_config_scaffold()
        self.router = Router()
        self.conv = Conversation(system=SYSTEM_PROMPT)
        self.hub = None
        self.mcp = "starting…"
        self.busy = ""
        self.loop = None
        self.lines: list[str] = []
        self.hero_visible = True   # AGX-style dashboard, hidden after first input
        self.anim = 0              # logo animation frame
        self.mouse_on = False      # OFF by default so the terminal's own click-drag
                                   # text selection / copy works; F2 toggles it on
                                   # for wheel-scroll. Drag-drop of files still works
                                   # either way (it pastes a path, not a mouse event).
        self.last_flag = None      # most recent solved flag, for Ctrl-Y copy

        self.transcript = TextArea(
            text="", read_only=True, scrollbar=True, wrap_lines=True, focusable=True,
            style="class:transcript")
        self.input = TextArea(
            height=1, multiline=False, wrap_lines=False, prompt="❯ ",
            style="class:input", accept_handler=self._accept)

        # the hero logo is tall; only show it when the window has the rows to spare,
        # otherwise a small terminal can't fit the layout and prompt_toolkit bails
        # with "Window too small…". The chat + input must always fit.
        def _rows():
            from prompt_toolkit.application import get_app
            try:
                return get_app().output.get_size().rows
            except Exception:
                return 40

        hero = ConditionalContainer(
            Window(FormattedTextControl(self._hero),
                   height=D(min=0, preferred=16), style="class:hero"),
            filter=Condition(lambda: self.hero_visible and _rows() >= 24))
        # header/status are 1 row each but get dropped on a very short window so the
        # transcript + input still have room.
        header = ConditionalContainer(
            Window(FormattedTextControl(self._header), height=1, style="class:header"),
            filter=Condition(lambda: _rows() >= 8))
        status = ConditionalContainer(
            Window(FormattedTextControl(self._status), height=1, style="class:status"),
            filter=Condition(lambda: _rows() >= 10))
        body = HSplit([
            header,
            hero,
            Frame(self.transcript, title="session"),
            Frame(self.input, title="message  ·  drag a file to solve"),
            status,
        ])
        self.app = Application(layout=Layout(body, focused_element=self.input),
                               key_bindings=self._keys(), style=STYLE,
                               full_screen=True,
                               mouse_support=Condition(lambda: self.mouse_on))
        self._boot_banner()

    # ---- chrome ----------------------------------------------------------
    def _header(self):
        n = sum(1 for _, s in self.router.roster() if s == "ready")
        brain = self.router.pinned or "auto"
        return [("class:header", f"  ✦ KRYPT  "),
                ("class:header.dim", f"multi-brain CTF solver · v{__version__}"),
                ("class:header.dim", "        "),
                ("class:header", f"{n} brains"),
                ("class:header.dim", f"  ·  brain: {brain}  ·  mcp: {self.mcp}  ")]

    def _status(self):
        hint = self.busy or "drag a file to solve"
        mouse = "mouse:on" if self.mouse_on else "mouse:off (select to copy)"
        return [("class:status", "  "),
                ("class:status.key", "enter"), ("class:status", " send   "),
                ("class:status.key", "ctrl-y"), ("class:status", " copy flag   "),
                ("class:status.key", "F2"), ("class:status", f" {mouse}   "),
                ("class:status", f"·   {hint}   "),
                ("class:status.key", "ctrl-q"), ("class:status", " quit  ")]

    def _hero(self):
        frags = [("", "\n")]
        hi = self.anim % 5  # which KRYPT letter glows this frame
        for row in LOGO:
            frags.append(("", "  "))
            for col, ch in enumerate(row):
                frags.append(("class:logo.hi" if col // 7 == hi else "class:logo", ch))
            frags.append(("", "\n"))
        frags.append(("class:hero.dim",
                      "   multi-brain CTF engine · fair-play · GPU cracking\n\n"))
        n = sum(1 for _, s in self.router.roster() if s == "ready")
        left = [
            ("Start here", "hero.head"),
            ("drag a file   → solve & print the flag", "hero.key"),
            ("/solve <dir>  crack a folder (--mcp --agy)", "hero.key"),
            ("/brains       list the models", "hero.key"),
            ("/mcp          150 hexstrike tools", "hero.key"),
            ("/model <n>    pick a brain · /help", "hero.key"),
        ]
        right = [
            ("Ready", "hero.head"),
            (f"{n} brains online", "hero.on"),
            ("live  · groq · openrouter · glm", "hero.dim"),
            ("free  · opencode · agy · pollinations · ollama", "hero.dim"),
            (f"mcp: {self.mcp}  ·  gpu: hashcat (RTX 3070 Ti)", "hero.dim"),
            ("fair-play · never reads hints", "hero.dim"),
        ]
        for i in range(max(len(left), len(right))):
            lt, lst = left[i] if i < len(left) else ("", "hero.dim")
            rt, rst = right[i] if i < len(right) else ("", "hero.dim")
            frags.append((f"class:{lst}", "  " + lt.ljust(46)))
            frags.append((f"class:{rst}", rt))
            frags.append(("", "\n"))
        return frags

    async def _animate(self):
        import asyncio
        while getattr(self.app, "is_running", False):
            await asyncio.sleep(0.45)
            if self.hero_visible:
                self.anim += 1
                self.app.invalidate()

    # ---- transcript ------------------------------------------------------
    def _render(self):
        self.transcript.text = "\n".join(self.lines)
        self.transcript.buffer.cursor_position = len(self.transcript.text)
        if self.app.is_running:
            self.app.invalidate()

    def log(self, line: str = ""):
        self.lines.append(line)
        if self.loop:
            self.loop.call_soon_threadsafe(self._render)
        else:
            self._render()

    def _boot_banner(self):
        self.lines += [""]  # transcript starts clean; the hero dashboard is the welcome
        self._render()

    # ---- lifecycle -------------------------------------------------------
    def _keys(self):
        kb = KeyBindings()

        @kb.add("c-q")
        @kb.add("c-c")
        def _(event):
            event.app.exit()

        @kb.add("c-l")
        def _(event):
            self.lines = []
            self._render()

        @kb.add("f2")      # toggle mouse capture: off = select/copy, on = wheel-scroll
        def _(event):
            self.mouse_on = not self.mouse_on
            self.log(f"  mouse {'ON — wheel scrolls, text-select OFF' if self.mouse_on else 'OFF — drag to select & copy'}")
            self._render()

        @kb.add("c-y")     # copy the last solved flag to the system clipboard
        def _(event):
            if self.last_flag:
                ok = self._clip(self.last_flag)
                self.log(f"  {'✓ flag copied to clipboard' if ok else '… no clipboard tool (wl-copy/xclip); flag saved to file'}: {self.last_flag}")
            else:
                self.log("  (no flag yet to copy)")
            self._render()

        @kb.add("pageup")      # keyboard scroll (mouse wheel is off so copy works)
        def _(event):
            w = self.transcript.window
            w.vertical_scroll = max(0, getattr(w, "vertical_scroll", 0) - 12)

        @kb.add("pagedown")
        def _(event):
            w = self.transcript.window
            w.vertical_scroll = getattr(w, "vertical_scroll", 0) + 12
        return kb

    # ---- copy / save helpers --------------------------------------------
    def _clip(self, text: str) -> bool:
        """Copy to the Wayland/X clipboard; return True on success."""
        import shutil
        import subprocess
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "-b"]):
            if shutil.which(cmd[0]):
                try:
                    subprocess.run(cmd, input=text.encode(), timeout=5, check=True)
                    return True
                except Exception:
                    continue
        return False

    def _save_flag(self, flag: str, workdir: str = "") -> str:
        """Always persist the flag to a file so it is retrievable even if copy fails."""
        import datetime
        from .config import CONFIG_DIR
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            (CONFIG_DIR / "last_flag.txt").write_text(flag + "\n")
            with (CONFIG_DIR / "solves.log").open("a") as f:
                f.write(f"{datetime.datetime.now().isoformat(timespec='seconds')}\t{flag}\t{workdir}\n")
            return str(CONFIG_DIR / "last_flag.txt")
        except Exception:
            return ""

    def _flag_won(self, res, workdir: str = ""):
        """Record a solved flag: remember it, auto-copy, auto-save, and tell the user."""
        self.last_flag = res.flag
        self.log(f"  ══════════ FLAG ══════════")
        self.log(f"   {res.flag}")
        self.log(f"  ── via {res.method}"
                 + (f" · {','.join(res.brains_used)}" if res.brains_used else "") + " ──")
        copied = self._clip(res.flag)
        path = self._save_flag(res.flag, workdir)
        tips = ["Ctrl-Y to copy"]
        if copied:
            tips = ["✓ copied to clipboard", "Ctrl-Y to copy again"]
        if path:
            tips.append(f"saved → {path}")
        self.log(f"  [{' · '.join(tips)}]")

    def _accept(self, buff):
        text = buff.text.strip()
        if text:
            threading.Thread(target=self._handle, args=(text,), daemon=True).start()
        return False  # clear the input line

    def run(self):
        def pre_run():
            import asyncio
            self.loop = asyncio.get_event_loop()
            self.loop.create_task(self._animate())
            threading.Thread(target=self._start_mcp, daemon=True).start()
        try:
            self.app.run(pre_run=pre_run)
        finally:
            if self.hub:
                self.hub.shutdown()

    # ---- MCP auto-start on launch ---------------------------------------
    def _start_mcp(self):
        try:
            up = self._hex_health()
            if not up and os.path.exists(HEX_START):
                self.log(f"  [mcp] starting hexstrike backend …")
                subprocess.Popen(["bash", HEX_START],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(30):
                    time.sleep(1)
                    if self._hex_health():
                        up = True
                        break
            from .mcp_hub import MCPHub
            self.hub = MCPHub()
            if self.hub.active:
                tot = sum(len(v) for v in self.hub.tool_index().values())
                self.mcp = "on"
                self.log(f"  [mcp] ready — {tot} tools across {', '.join(self.hub.tool_index())}")
            else:
                self.mcp = "off"
                self.log(f"  [mcp] no servers connected ({self.hub.errors})")
        except Exception as e:
            self.mcp = "off"
            self.log(f"  [mcp] startup error: {e}")
        if self.loop:
            self.loop.call_soon_threadsafe(self.app.invalidate)

    @staticmethod
    def _hex_health() -> bool:
        try:
            return requests.get("http://127.0.0.1:8889/health", timeout=2).status_code == 200
        except Exception:
            return False

    # ---- input handling --------------------------------------------------
    def _handle(self, text: str):
        if self.hero_visible:   # dashboard gives way to the transcript on first use
            self.hero_visible = False
            if self.loop:
                self.loop.call_soon_threadsafe(self.app.invalidate)
        try:
            dropped = _dropped_paths(text)
            if dropped:
                self._solve_paths(dropped)
            elif text.startswith("/"):
                self._command(text)
            else:
                paths = extract_local_paths(text)
                if paths:
                    self._solve_challenge(text, paths)
                elif looks_like_challenge(text):
                    self._solve_text(text)
                else:
                    self._chat(text)
        except Exception as e:
            self.log(f"  [err] {e}")
        self.busy = ""
        if self.loop:
            self.loop.call_soon_threadsafe(self.app.invalidate)

    def _command(self, line: str):
        cmd, _, arg = line[1:].partition(" ")
        cmd, arg = cmd.lower(), arg.strip()
        if cmd in ("quit", "exit", "q"):
            self.app.exit()
        elif cmd in ("help", "h", "?"):
            self.log("  paste a challenge or a file/dir path → auto-classify & solve")
            self.log("  commands: drag a file · /solve <dir> [--mcp|--agy] · /chat <msg> · "
                     "/campaign <ctf-url> · /brains · /mcp · /model <name>|auto · /reset · /quit")
            self.log("  keys: Ctrl-Y copy flag · F2 toggle mouse (off = drag-select to copy) · "
                     "PgUp/PgDn scroll · Ctrl-L clear · Ctrl-Q quit")
            self.log("  every solved flag is also saved to ~/.config/krypt/last_flag.txt")
        elif cmd == "solve":
            parts = arg.split()
            if not parts:
                self.log("  usage: /solve <dir> [--mcp] [--agy] [--prefix flag]"); return
            self._solve_paths([parts[0]], parts)
        elif cmd in ("brains", "models"):
            for p, s in self.router.roster():
                dot = "●" if s == "ready" else "○"
                self.log(f"  {dot} {p.name:18} {s:14} {p.model}")
        elif cmd == "mcp":
            if self.hub and self.hub.active:
                for srv, tools in self.hub.tool_index().items():
                    self.log(f"  ● {srv}: {len(tools)} tools  ({', '.join(tools[:10])}…)")
            else:
                self.log(f"  mcp: {self.mcp}")
        elif cmd == "model":
            if arg in ("auto", "off", ""):
                self.router.pin(None); self.log("  brain: auto (failover)")
            elif self.router.pin(arg):
                self.log(f"  brain pinned → {arg}")
            else:
                self.log(f"  no brain '{arg}' — /brains")
        elif cmd == "chat":
            if arg:
                self._chat(arg)
            else:
                self.log("  usage: /chat <message>  (force a chat reply, skip auto-solve)")
        elif cmd == "reset":
            self.conv.reset(); self.log("  chat cleared")
        elif cmd == "campaign":
            self._campaign(arg)
        else:
            self.log(f"  unknown /{cmd} — /help")

    def _campaign(self, arg):
        from .campaign import run_campaign
        from .scoreboard import load_creds
        creds = load_creds()
        parts = arg.split()
        url = parts[0] if parts and not parts[0].startswith("-") else creds.get("url")
        if not url:
            self.log("  usage: /campaign <ctfd-url>  (or set CTFD_URL/CTFD_TOKEN in keys.env)")
            return
        token = parts[parts.index("--token") + 1] if "--token" in parts else creds.get("token")
        cookie = creds.get("cookie")
        self.busy = "campaign…"
        self.log(f"  ⚔ campaign → {url}")
        try:
            rep = run_campaign(url, self.router, token=token, cookie=cookie,
                               hub=self.hub, on_event=lambda k, d: self.log(f"    [{k}] {d}"))
            for ln in rep.summary().splitlines():
                self.log("  " + ln)
        except Exception as e:
            self.log(f"  [campaign error] {e}")

    def _solve_paths(self, paths, argv=None):
        argv = argv or []
        brain = "agy-hydrogen" if "--agy" in argv else None
        if "--brain" in argv:
            brain = argv[argv.index("--brain") + 1]
        prefix = argv[argv.index("--prefix") + 1] if "--prefix" in argv else ""
        use_mcp = "--mcp" in argv
        real = [os.path.expanduser(p) for p in paths if os.path.exists(os.path.expanduser(p))]
        if not real:
            self.log(f"  no such path: {paths}"); return
        if brain and not self.router.pin(brain):
            self.log(f"  no brain '{brain}'"); return

        if len(real) == 1 and Path(real[0]).is_dir():
            workdir = real[0]
        else:
            workdir = tempfile.mkdtemp(prefix="krypt_drop_")
            for p in real:
                pp = Path(p)
                (shutil.copytree if pp.is_dir() else shutil.copy2)(
                    p, Path(workdir) / pp.name if pp.is_dir() else workdir)

        self.busy = "solving…"
        self.log("")
        self.log(f"  ✦ solving {', '.join(Path(p).name for p in real)}"
                 + (f"  [brain: {brain}]" if brain else "") + " [planner+mcp]")
        # Planner path: deterministic pre-pass (instant wins) → specialist executors
        # with the MCP toolset always on → evidence carryover, escalation, and a
        # verification gate. A strict upgrade over the flat solve.
        from .planner import run as plan_run
        res = plan_run("Recover the flag from these files.", workdir, self.router,
                       expect_prefix=prefix, hub=self.hub,
                       on_event=lambda k, d="": self.log(f"     {k}: {d}"))
        if brain:
            self.router.pin(None)
        self.log("")
        if res.solved:
            self._flag_won(res, workdir)
        else:
            self.log(f"  ✗ no verified flag after {res.attempts} attempts — "
                     "try: drag again after /model agy-hydrogen")
        self.log("")

    def _solve_challenge(self, text: str, paths: list):
        """A pasted challenge that references local file(s): load them and solve,
        using the pasted text as the description and auto-detecting the flag format."""
        import re
        import shutil
        import tempfile
        from pathlib import Path
        from .agent import solve
        if len(paths) == 1 and Path(paths[0]).is_dir():
            workdir = paths[0]
        else:
            workdir = tempfile.mkdtemp(prefix="krypt_chal_")
            for p in paths:
                pp = Path(p)
                try:
                    if pp.is_dir():
                        shutil.copytree(pp, Path(workdir) / pp.name, dirs_exist_ok=True)
                    else:
                        shutil.copy2(p, workdir)
                except Exception as e:
                    self.log(f"  could not copy {pp.name}: {e}")
        # guess the flag format from the description (e.g. 'L3m0n{reference}')
        m = re.search(r"\b([A-Za-z0-9_]{2,15})\{[^}\n]{1,40}\}", text)
        prefix = m.group(1) if m else ""
        pat = (re.escape(prefix) + r"\{[^}\r\n]{1,160}\}") if prefix else None
        names = ", ".join(Path(p).name for p in paths)
        self.busy = "solving…"
        self.log("")
        self.log(f"  ✦ challenge — files: {names}" + (f"  · format {prefix}{{…}}" if prefix else ""))
        kw = {"expect_prefix": prefix}
        if pat:
            kw["flag_pattern"] = pat
        from .planner import run as plan_run
        res = plan_run(text, workdir, self.router, hub=self.hub,
                       on_event=lambda k, d="": self.log(f"     {k}: {d}"), **kw)
        self.log("")
        if res.solved:
            self._flag_won(res, workdir)
        else:
            self.log(f"  ✗ no verified flag after {res.attempts} attempts — "
                     "try: /solve the folder with --agy")
        self.log("")

    def _solve_text(self, text: str):
        """A pasted challenge with NO local file — copy-paste a CTF prompt/ciphertext
        straight into the terminal. Write it to a workdir, classify it, and run the
        planner (deterministic ladder/RSA pre-pass → specialists + MCP), streaming the
        full progress. The flag format is read from the prompt (preferring a 'Format:'
        spec, so a decoy like CTF{NOT_THE_REAL_FLAG} is not mistaken for the target)."""
        import re
        import tempfile
        from pathlib import Path
        workdir = tempfile.mkdtemp(prefix="krypt_paste_")
        (Path(workdir) / "challenge.txt").write_text(text)
        prefix = detect_flag_format(text)
        pat = (re.escape(prefix) + r"\{[^}\r\n]{1,160}\}") if prefix else None
        self.busy = "solving…"
        self.log("")
        self.log(f"  ✦ pasted challenge ({len(text)} chars, no file) — classifying & solving"
                 + (f"  · format {prefix}{{…}}" if prefix else ""))
        kw = {"expect_prefix": prefix}
        if pat:
            kw["flag_pattern"] = pat
        from .planner import run as plan_run
        res = plan_run(text.strip(), workdir, self.router, hub=self.hub,
                       on_event=lambda k, d="": self.log(f"     {k}: {d}"), **kw)
        self.log("")
        if res.solved:
            self._flag_won(res, workdir)
        else:
            self.log(f"  ✗ no verified flag after {res.attempts} attempts — "
                     "paste again after /model agy-hydrogen, or /chat to discuss it")
        self.log("")

    def _chat(self, text: str):
        self.conv.user(text)
        self.busy = "thinking…"
        if self.loop:
            self.loop.call_soon_threadsafe(self.app.invalidate)
        self.log(f"  ❯ {text}")
        try:
            reply, brain = self.router.chat(self.conv.to_messages(), max_tokens=2048)
            self.conv.assistant(reply)
            self.log(f"  ✦ {brain}")
            for ln in reply.splitlines():
                self.log(f"    {ln}")
            self.log("")
        except Exception as e:
            self.log(f"  [err] {e}")
            if self.conv.messages and self.conv.messages[-1]["role"] == "user":
                self.conv.messages.pop()


def run():
    KryptApp().run()


if __name__ == "__main__":
    run()
