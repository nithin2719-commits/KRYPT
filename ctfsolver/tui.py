"""KRYPT Interactive Terminal UI (TUI).

Provides an AGX/Claude-style interactive terminal experience tailored to CTF
hunting:
  - Animated ANSI-Shadow KRYPT wordmark & two-column Welcome Card
  - Bordered multi-line input box with slash-command + path completion
  - Live shimmering hunt indicator with real-time stage updates
  - Rich flag capture panels, triage tables, Vault writeup reader, Worker/Watch
    controls, and plugin arsenal explorer
  - Clean fallback to plain prompt when Rich/prompt_toolkit or TTY is absent
"""
from __future__ import annotations

import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterable

try:
    from rich import box as rbox
    from rich.console import Console, Group
    from rich.live import Live
    from rich.markdown import Markdown
    from rich.padding import Padding
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    HAS_RICH = True
except ImportError:  # pragma: no cover
    HAS_RICH = False

try:
    from prompt_toolkit.application import Application
    from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
    from prompt_toolkit.completion import Completer, Completion
    from prompt_toolkit.filters import Condition
    from prompt_toolkit.history import FileHistory
    from prompt_toolkit.key_binding import KeyBindings
    from prompt_toolkit.layout import HSplit, Layout, VSplit, Window
    from prompt_toolkit.layout.controls import FormattedTextControl
    from prompt_toolkit.layout.dimension import Dimension
    from prompt_toolkit.layout.menus import CompletionsMenu
    from prompt_toolkit.layout.processors import AfterInput, ConditionalProcessor
    from prompt_toolkit.output import ColorDepth
    from prompt_toolkit.styles import Style
    from prompt_toolkit.widgets import TextArea
    HAS_PT = True
except ImportError:  # pragma: no cover
    HAS_PT = False

from . import ai, ai_api, agents, detect, vault
from .scoreboard import Scoreboard, get_scoreboard, get_scoreboard_config, save_scoreboard_config
from .solvers.registry import auto_discover, get_registry

# Palette: KRYPT monochrome + spectral ice-cyan accents (matching KRYPT Web UI & AGX TUI)
FG, FG2, MUTE, DIM, LINE = "#f5f5f6", "#cfcfd3", "#8b8b92", "#56565c", "#333842"
CYAN, CYAN_HI, CYAN_LO = "#7dd3fc", "#bae6fd", "#38bdf8"
OK_C, WARN_C, ERR_C = "#4ade80", "#fbbf24", "#f87171"

ENGINES = ("all", "god", "swarm", "triage", "local", "claude", "api", "agy")
CATEGORIES = ("auto", "pwn", "rev", "web", "crypto", "forensics", "stego", "osint", "network", "misc")

# "ANSI Shadow" letters for KRYPT
LETTERS = {
    "K": ["██╗  ██╗", "██║ ██╔╝", "█████╔╝ ", "██╔═██╗ ", "██║  ██╗", "╚═╝  ╚═╝"],
    "R": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"],
    "Y": ["██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "],
    "P": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔═══╝ ", "██║     ", "╚═╝     "],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
}
ORDER = ["K", "R", "Y", "P", "T"]

HUNT_VERBS = [
    "Hunting", "Decoding", "Probing", "Carving", "Unwrapping",
    "Analyzing", "Deobfuscating", "Tracing", "Solving", "Sweeping",
]
GLYPHS = ["·", "∙", "×", "✕", "◆", "◈", "◆", "✕"]

COMMANDS = {
    "/hunt": "hunt target, URL, host:port, or ciphertext",
    "/plan": "profile target and show intelligent multi-tier execution plan",
    "/god": "APEX multi-tier solver (Tier 1 + parallel plugins + Swarm)",
    "/swarm": "multi-agent specialist swarm with shared blackboard",
    "/triage": "fast offline deterministic triage only",
    "/mcp": "inspect MCP ecosystem, tools, and permissions (/mcp [list|check|tools <srv>])",
    "/triggers": "inspect automation trigger rules, policy, and audit log",
    "/engine": "set or cycle engine (all|god|swarm|triage|local|claude|api|agy)",
    "/cat": "set domain category (auto|pwn|rev|web|crypto|forensics|stego|osint|network|misc)",
    "/fmt": "set flag format (e.g. picoCTF{...}) or '/fmt clear'",
    "/event": "set Vault event name",
    "/worker": "active CTF worker (status|start|stop|sync|queue|clear|strategy|add)",
    "/watch": "live folder auto-hunt (start <dir>|stop|status)",
    "/scoreboard": "CTFd/rCTF scoreboard (status|connect <plat> <url> <tok>|sync)",
    "/submit": "submit flag directly (/submit <flag> [chall_id])",
    "/vault": "browse saved events & writeups (/vault [solve_id])",
    "/solvers": "list registered solver plugins",
    "/doctor": "environment readiness check",
    "/gui": "launch or check KRYPT Web GUI (127.0.0.1:8777)",
    "/copy": "copy last captured flag (or '/copy md' for report)",
    "/clear": "clear screen and redraw welcome card",
    "/help": "show commands and keybindings",
    "/quit": "exit KRYPT TUI",
}
NO_ARG_CMDS = {"/help", "/solvers", "/doctor", "/gui", "/triggers", "/clear", "/quit", "/exit"}


def _animate() -> bool:
    return (
        sys.__stdout__ is not None
        and sys.__stdout__.isatty()
        and not os.environ.get("KRYPT_NO_ANIM")
        and os.environ.get("TERM", "") != "dumb"
    )


def _hex(c: str) -> tuple[int, int, int]:
    c = c.lstrip("#")
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16))


def _mix(a: str, b: str, t: float) -> str:
    t = max(0.0, min(1.0, t))
    x, y = _hex(a), _hex(b)
    return "#%02x%02x%02x" % tuple(round(x[i] + (y[i] - x[i]) * t) for i in range(3))


def _color_depth():
    if not HAS_PT:
        return None
    env = ColorDepth.from_env()
    if env:
        return env
    term = os.environ.get("TERM", "")
    if os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit") or any(
        k in term for k in ("kitty", "ghostty", "wezterm", "alacritty", "foot", "direct")
    ):
        return ColorDepth.DEPTH_24_BIT
    return None


def _cols() -> int:
    return shutil.get_terminal_size((100, 30)).columns


def _copy_clipboard(text: str) -> bool:
    if not text:
        return False
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"], ["pbcopy"]):
        exe = shutil.which(cmd[0])
        if exe:
            try:
                subprocess.run([exe, *cmd[1:]], input=text.encode("utf-8"), timeout=2, check=True)
                return True
            except Exception:
                pass
    return False


class KryptLogo:
    """Animated ANSI-Shadow KRYPT wordmark (identical feel to AGX's bouncing wave)."""
    DURATION = 1.35
    W = 48

    def __init__(self, headroom: int = 1):
        self.headroom = headroom

    @staticmethod
    def wave(t: float, i: int, amp: float = 1.0, span: float = 0.9) -> int:
        decay = max(0.0, 1.0 - t / span)
        return round(-math.sin(t * 9.0 - i * 0.95) * amp * decay)

    def _colour(self, ch: str, letter: str, row: int, glow: float) -> str | None:
        if ch == " ":
            return None
        solid = ch == "█"
        if letter in ("K", "T"):
            base = _mix(CYAN_HI, CYAN_LO, row / 5) if solid else "#264e66"
        else:
            base = FG if solid else "#3a404b"
        return _mix(base, "#ffffff", glow * (0.85 if solid else 0.55)) if glow else base

    def render(self, t: float | None = None, indent: int = 1):
        hr = self.headroom
        rows = hr + 6 + 1
        grid: list[list[tuple[str, str | None]]] = [[(" ", None)] * self.W for _ in range(rows)]
        band = ((t - 0.35) / 0.9 * 55 - 6) if (t is not None and 0.35 < t < self.DURATION) else None
        x = 0
        for i, name in enumerate(ORDER):
            art = LETTERS[name]
            w = len(art[0])
            off, visible = 0, True
            if t is not None:
                dt = t - 0.07 * i
                if dt < 0:
                    visible = False
                elif dt < 0.22:
                    off = round(2 * (1 - dt / 0.22))
                else:
                    off = self.wave(t - 0.25, i)
            if visible:
                for r, line in enumerate(art):
                    rr = hr + r + off
                    if 0 <= rr < rows:
                        for c, ch in enumerate(line):
                            if x + c >= self.W:
                                break
                            glow = max(0.0, 1.0 - abs((x + c) - band - r * 0.6) / 3.2) if band is not None else 0.0
                            grid[rr][x + c] = (ch, self._colour(ch, name, r, glow))
            x += w + 1
        out = []
        for row in grid:
            line = Text(" " * indent)
            for ch, col in row:
                line.append(ch, style=col or "")
            out.append(line)
        return Text("\n").join(out)


class KryptShimmer:
    """Live morphing glyph + shimmering verb status line during hunts."""

    def __init__(self, engine: str = "all"):
        self.t0 = time.time()
        self.engine = engine
        self.stage = "init"
        self.detail = ""

    def update(self, stage: str, detail: str = "") -> None:
        self.stage = stage
        if detail:
            self.detail = detail

    def __rich_console__(self, console, options):
        t = time.time() - self.t0
        g = GLYPHS[int(t / 0.1) % len(GLYPHS)]
        pulse = (math.sin(t * 5.0) + 1.0) / 2.0
        out = Text()
        out.append("  " + g + " ", style=f"bold {_mix(CYAN_LO, CYAN_HI, pulse)}")
        verb = HUNT_VERBS[int(t / 2.2) % len(HUNT_VERBS)]
        word = f"{verb}…"
        band = (t * 16.0) % (len(word) + 10) - 4
        for i, ch in enumerate(word):
            d = abs(i - band)
            out.append(ch, style=_mix("#6d8fb0", "#f5f5f6", max(0.0, 1.0 - d / 3.0)))
        bits = [self.engine.upper(), self.stage.upper(), f"{t:.1f}s"]
        if self.detail:
            dtxt = self.detail if len(self.detail) <= 44 else self.detail[:43] + "…"
            bits.append(dtxt)
        out.append("  " + " · ".join(bits), style=DIM)
        yield out


def _gather_env_info(state: dict[str, Any]) -> dict[str, Any]:
    auto_discover()
    reg = get_registry()
    avail = agents.available()
    avail["api"] = ai_api.available()
    avail["ollama"] = ai.available()
    sb_cfg = get_scoreboard_config()
    evs = vault.list_events().get("events", [])
    solves_total = sum(len(e.get("solves", [])) for e in evs)
    rk = any(os.path.exists(p) for p in ("/usr/share/wordlists/rockyou.txt", "/usr/share/wordlists/rockyou.txt.gz", os.path.expanduser("~/wordlists/rockyou.txt")))
    py_mods = []
    for mod in ("angr", "z3", "pwn", "Crypto", "gmpy2"):
        try:
            import importlib.util
            if importlib.util.find_spec(mod) is not None:
                py_mods.append(mod)
        except Exception:
            pass
    return {
        "plugins": len(reg),
        "py_mods": py_mods,
        "rockyou": rk,
        "engines": avail,
        "ollama_model": ai.default_model() if avail["ollama"] else None,
        "scoreboard": sb_cfg.get("url", ""),
        "vault_solves": solves_total,
        "vault_events": len(evs),
        "state": state,
    }


def build_welcome_card(info: dict[str, Any], t: float | None = None, width: int = 100):
    if width < 52:
        return Text.assemble(("  ◆ ", f"bold {CYAN}"), ("KRYPT v3.0", f"bold {FG}"), (" · CTF Flag Hunter", DIM))

    logo = KryptLogo(headroom=1).render(t, indent=1)
    tagline = Text.assemble(
        ("  Welcome to ", FG2), ("KRYPT", f"bold {FG}"),
        ("  ·  autonomous multi-tier CTF triage & flag hunter" if width >= 76 else "  ·  CTF flag hunter", MUTE),
    )

    tips = Table.grid(padding=(0, 2))
    tips.add_column(style=FG2, no_wrap=True)
    tips.add_column(style=DIM)
    for k, v in [
        ("<target>", "file, URL, host:port, or ciphertext"),
        ("/god", "APEX multi-tier (BFS + plugins + Swarm)"),
        ("/swarm", "multi-agent specialist blackboard"),
        ("/worker", "active competition daemon & queue"),
        ("/watch <dir>", "auto-hunt files on drop"),
        ("/vault", "saved flags & writeups"),
        ("/gui", "launch Web UI (127.0.0.1:8777)"),
        ("/help", "all commands & shortcuts"),
    ]:
        tips.add_row(k, v)

    right = Table.grid(padding=0)
    right.add_column()
    head = lambda s: Text(s, style=f"bold {CYAN}")
    right.add_row(head("Ready"))

    g = Table.grid(padding=(0, 2))
    g.add_column(style=MUTE, no_wrap=True, width=10)
    g.add_column(style=FG2, overflow="ellipsis")
    eng = info["engines"]
    ai_list = [k for k, ok in [("Ollama", eng.get("ollama")), ("Claude-API", eng.get("api")), ("Claude-MCP", eng.get("claude")), ("AGY", eng.get("agy"))] if ok]
    g.add_row("plugins", f"{info['plugins']} registered solvers")
    g.add_row("solvers", " · ".join(info["py_mods"]) if info["py_mods"] else "stdlib core")
    g.add_row("engines", " · ".join(ai_list) if ai_list else "offline deterministic")
    g.add_row("rockyou", "ready" if info["rockyou"] else "not found")
    g.add_row("scoreboard", info["scoreboard"] or "not linked (/scoreboard)")
    g.add_row("vault", f"{info['vault_solves']} flag(s) across {info['vault_events']} event(s)")
    right.add_row(g)

    st = info["state"]
    right.add_row(Text(""))
    right.add_row(head("Session"))
    right.add_row(Text.assemble(
        ("engine ", MUTE), (st["engine"].upper(), f"bold {CYAN}"),
        ("  ·  domain ", MUTE), (st["category"].upper(), FG),
        ("  ·  event ", MUTE), (st["event"] or "default", FG2),
    ))
    if st.get("flag_format"):
        right.add_row(Text.assemble(("format ", MUTE), (st["flag_format"], OK_C)))

    divider = rbox.Box("    \n  │ \n    \n  │ \n    \n    \n  │ \n    \n")
    cw = min(width, 112)
    if cw >= 86:
        body = Table(box=divider, show_header=False, show_edge=False, padding=(0, 1), expand=True, border_style=LINE)
        body.add_column(width=42)
        body.add_column(ratio=1)
        body.add_row(Group(head("Start here"), tips), right)
    else:
        body = Group(head("Start here"), tips, Text(""), right)

    title = Text.assemble((" ◆ ", f"bold {CYAN}"), ("KRYPT", f"bold {FG}"), (" v3.0 ", MUTE))
    card = Panel(body, box=rbox.ROUNDED, border_style=LINE, padding=(0, 1), width=cw, title=title, title_align="left")
    cwd = os.getcwd().replace(os.path.expanduser("~"), "~", 1)
    foot = Text.assemble(("  " + st["engine"].upper(), f"bold {CYAN}"), (f" · {cwd}", DIM))
    return Group(logo, tagline, Text(""), card, foot)


if HAS_PT:
    class SlashAndPathCompleter(Completer):
        """Completes /commands, subcommands, engines, categories, and file paths."""

        def get_completions(self, document, complete_event):
            text = document.text_before_cursor
            if text.startswith("/"):
                parts = text.split(" ")
                if len(parts) == 1:
                    pref = parts[0].lower()
                    for cmd, desc in COMMANDS.items():
                        if cmd.startswith(pref):
                            yield Completion(cmd, start_position=-len(pref), display=cmd, display_meta=desc)
                    return
                cmd = parts[0].lower()
                cur = parts[-1]
                if cmd == "/engine" and len(parts) == 2:
                    for e in ENGINES:
                        if e.startswith(cur.lower()):
                            yield Completion(e, start_position=-len(cur))
                    return
                if cmd == "/cat" and len(parts) == 2:
                    for c in CATEGORIES:
                        if c.startswith(cur.lower()):
                            yield Completion(c, start_position=-len(cur))
                    return
                if cmd == "/worker" and len(parts) == 2:
                    for s in ("status", "start", "stop", "sync", "queue", "clear", "add", "strategy"):
                        if s.startswith(cur.lower()):
                            yield Completion(s, start_position=-len(cur))
                    return
                if cmd == "/watch" and len(parts) == 2:
                    for s in ("start", "stop", "status"):
                        if s.startswith(cur.lower()):
                            yield Completion(s, start_position=-len(cur))
                    return
                if cmd == "/scoreboard" and len(parts) == 2:
                    for s in ("status", "connect", "sync"):
                        if s.startswith(cur.lower()):
                            yield Completion(s, start_position=-len(cur))
                    return
                if cmd == "/mcp" and len(parts) == 2:
                    for s in ("list", "check", "tools", "export"):
                        if s.startswith(cur.lower()):
                            yield Completion(s, start_position=-len(cur))
                    return
                # Otherwise offer file path completion for the current token
                yield from self._path_completions(cur)
                return

            # File path completion when typing a path token
            tok = text.split()[-1] if text.strip() and not text.endswith(" ") else ""
            if tok and ("/" in tok or tok.startswith((".", "~"))):
                yield from self._path_completions(tok)

        def _path_completions(self, token: str):
            expanded = os.path.expanduser(token)
            d = os.path.dirname(expanded) or "."
            base = os.path.basename(expanded)
            if not os.path.isdir(d):
                return
            try:
                for name in sorted(os.listdir(d)):
                    if name.startswith(".") and not base.startswith("."):
                        continue
                    if name.startswith(base):
                        full = os.path.join(d, name)
                        suffix = "/" if os.path.isdir(full) else ""
                        yield Completion(name[len(base):] + suffix, start_position=0, display=name + suffix)
            except OSError:
                pass


    class KryptInputBox:
        """Bordered rounded prompt box modeled on AGX's InputBox."""

        def __init__(self, state: dict[str, Any], history_path: str):
            self.state = state
            self.last_cc = 0.0
            self.note = ""
            os.makedirs(os.path.dirname(history_path), exist_ok=True)
            empty = Condition(lambda: not self.ta.text)
            self.ta = TextArea(
                multiline=True,
                wrap_lines=True,
                completer=SlashAndPathCompleter(),
                complete_while_typing=True,
                history=FileHistory(history_path),
                auto_suggest=AutoSuggestFromHistory(),
                height=Dimension(min=1, max=10),
                dont_extend_height=True,
                prompt=[("class:arrow", "› ")],
                input_processors=[
                    ConditionalProcessor(
                        AfterInput("target path, URL, host:port, ciphertext, or /help", style="class:placeholder"),
                        empty,
                    )
                ],
                style="class:input",
                focus_on_click=True,
            )

            kb = KeyBindings()

            @kb.add("enter")
            def _(e):
                buf = self.ta.buffer
                cs = buf.complete_state
                if cs and cs.completions:
                    comp = cs.current_completion or cs.completions[0]
                    buf.apply_completion(comp)
                    word = buf.text.strip()
                    if not (word.startswith("/") and word in NO_ARG_CMDS):
                        if word.startswith("/") and " " not in word and not buf.text.endswith(" "):
                            buf.insert_text(" ")
                        return
                txt = buf.text
                if not txt.strip():
                    return
                buf.append_to_history()
                e.app.exit(result=txt)

            @kb.add("escape", "enter")
            @kb.add("c-j")
            def _(e):
                e.current_buffer.insert_text("\n")

            @kb.add("s-tab")
            def _(e):
                idx = ENGINES.index(self.state["engine"]) if self.state["engine"] in ENGINES else 0
                self.state["engine"] = ENGINES[(idx + 1) % len(ENGINES)]
                self.note = f"engine -> {self.state['engine'].upper()}"

            @kb.add("c-c")
            def _(e):
                if self.ta.text:
                    self.ta.buffer.reset()
                    return
                if time.time() - self.last_cc < 2.0:
                    e.app.exit(result=None)
                else:
                    self.last_cc = time.time()
                    self.note = "press ctrl+c again to quit"

            @kb.add("c-d")
            def _(e):
                if not self.ta.text:
                    e.app.exit(result=None)

            def hints_left():
                if self.note and (time.time() - self.last_cc < 2.0 or self.note.startswith("engine ->")):
                    msg = self.note
                    return [("class:warn", "  " + msg)]
                bits = [
                    ("class:key", f"  {self.state['engine'].upper()}"),
                    ("class:hint", f" · {self.state['category'].upper()}"),
                    ("class:hint", f" · event:{self.state['event'] or 'default'}"),
                ]
                if self.state.get("flag_format"):
                    bits.append(("class:ok", f" · fmt:{self.state['flag_format']}"))
                return bits

            def hints_right():
                out = []
                for k, v in (("enter", "hunt"), ("alt+enter", "newline"), ("shift+tab", "engine"), ("/", "cmds"), ("ctrl+c", "clear")):
                    out += [("class:key", k), ("class:hint", f" {v}  ")]
                return out

            def label():
                g = GLYPHS[int(time.time() / 0.16) % len(GLYPHS)] if _animate() else "◆"
                return [
                    ("class:border", "╭─"),
                    ("class:glyph", f" {g}"),
                    ("class:label", f" krypt · {self.state['engine']} "),
                ]

            line = lambda ch, **kw: Window(char=ch, height=1, style="class:border", **kw)
            fixed = lambda fn: Window(FormattedTextControl(fn), height=1, dont_extend_width=True)
            side = lambda: Window(char="│", width=1, style="class:border")
            gap = lambda: Window(width=1, height=1)

            frame = HSplit([
                VSplit([fixed(label), line("─"), line("╮", width=1), gap()]),
                VSplit([side(), Window(width=1), self.ta, Window(width=1), side(), gap()]),
                VSplit([line("╰", width=1), line("─"), line("╯", width=1), gap()]),
            ])
            menu = CompletionsMenu(max_height=9, scroll_offset=1)
            layout = Layout(
                HSplit([
                    frame,
                    menu,
                    VSplit([fixed(hints_left), Window(height=1), fixed(hints_right), gap()], style="class:bar"),
                ]),
                focused_element=self.ta,
            )
            style = Style.from_dict({
                "border": LINE,
                "glyph": f"bold {CYAN}",
                "label": FG2,
                "arrow": f"bold {CYAN}",
                "input": FG,
                "placeholder": DIM,
                "bar": MUTE,
                "hint": DIM,
                "key": FG2,
                "ok": OK_C,
                "warn": WARN_C,
                "auto-suggestion": DIM,
                "completion-menu": "bg:#0b0c10",
                "completion-menu.completion": f"bg:#0b0c10 {FG2}",
                "completion-menu.completion.current": "bg:#192638 #ffffff bold",
                "completion-menu.meta.completion": f"bg:#0b0c10 {DIM}",
                "completion-menu.meta.completion.current": f"bg:#192638 {FG2}",
                "scrollbar.background": "bg:#111318",
                "scrollbar.button": "bg:#333842",
            })
            self.app = Application(
                layout=layout,
                key_bindings=kb,
                style=style,
                full_screen=False,
                erase_when_done=True,
                mouse_support=False,
                color_depth=_color_depth(),
                refresh_interval=0.16 if _animate() else None,
            )

        def ask(self) -> str | None:
            self.ta.text = ""
            self.last_cc = 0.0
            self.note = ""
            return self.app.run()


def _parse_hunt_input(raw: str) -> tuple[str, str]:
    """Split raw user input into (target, briefing).

    Handles:
      - Quoted/drag-dropped file path ('/path/to/file' or file:///path/to/file)
      - URLs (https://...) or host:port / 'nc host port'
      - '<existing_file> <briefing...>'
      - Multi-line briefings or raw ciphertext strings
    """
    s = (raw or "").strip()
    if not s:
        return ("", "")

    if s.startswith("file://"):
        s = s[7:]

    # Single quoted path
    if (s.startswith("'") and s.endswith("'") and s.count("'") == 2) or (
        s.startswith('"') and s.endswith('"') and s.count('"') == 2
    ):
        cand = os.path.expanduser(s[1:-1].strip())
        if os.path.exists(cand):
            return (cand, "")

    lines = s.splitlines()
    first = lines[0].strip().strip("'\"")
    rest = "\n".join(lines[1:]).strip()

    first_exp = os.path.expanduser(first)
    if os.path.exists(first_exp):
        return (first_exp, rest)

    # First shell token might be a path followed by inline briefing
    try:
        toks = shlex.split(first)
    except ValueError:
        toks = first.split()
    if toks:
        t0 = os.path.expanduser(toks[0])
        if os.path.exists(t0):
            inline_brief = first[len(toks[0]):].strip()
            combined_brief = "\n".join(x for x in (inline_brief, rest) if x)
            return (t0, combined_brief)

    # URL or host:port as single token
    if "\n" not in s and " " not in s:
        if s.startswith(("http://", "https://")) or re.fullmatch(r"[\w.\-]+:\d{1,5}", s):
            return (s, "")

    m_nc = re.fullmatch(r"nc\s+([\w.\-]+)\s+(\d{1,5})", s, re.I)
    if m_nc:
        return (f"{m_nc.group(1)}:{m_nc.group(2)}", "")

    # Single-line raw ciphertext/hash/token vs multi-line briefing
    if "\n" not in s and len(s) <= 4096:
        return (s, s)
    return ("", s)


class KryptTUI:
    """Interactive KRYPT TUI controller."""

    def __init__(
        self,
        engine: str = "all",
        category: str = "auto",
        event: str = "default",
        flag_format: str = "",
    ):
        self.state: dict[str, Any] = {
            "engine": engine if engine in ENGINES else "all",
            "category": category if category in CATEGORIES else "auto",
            "event": event or "default",
            "flag_format": flag_format or os.environ.get("CTF_FLAG_FORMAT", ""),
        }
        self.con = Console() if HAS_RICH else None
        self.last_flag = ""
        self.last_markdown = ""
        self._watcher = None
        self._history_path = os.path.expanduser("~/.config/krypt/tui_history")

    def _print(self, obj: Any) -> None:
        if self.con is not None:
            self.con.print(obj)
        else:
            print(obj)

    def _echo_user(self, raw: str) -> None:
        if self.con is not None:
            t = Text.assemble(("› ", f"bold {CYAN}"), (raw, FG))
            self.con.print(Padding(t, (0, 1), style="on #14171f", expand=True))
        else:
            print(f"> {raw}")

    def _show_welcome(self) -> None:
        if self.con is None:
            print("KRYPT v3.0 TUI — type a target or /help")
            return
        info = _gather_env_info(self.state)
        w = max(40, _cols() - 2)
        if _animate() and w >= 52:
            t0 = time.time()
            with Live(build_welcome_card(info, 0.0, w), console=self.con, refresh_per_second=30, transient=True) as live:
                while time.time() - t0 < KryptLogo.DURATION:
                    live.update(build_welcome_card(info, time.time() - t0, w))
                    time.sleep(0.03)
        self.con.print(build_welcome_card(info, None, w))

    def _execute_hunt(self, target: str, briefing: str, engine_override: str = "") -> dict[str, Any]:
        from gui import server as gui_server

        eng = (engine_override or self.state["engine"]).lower()
        cat = self.state["category"]
        ev = self.state["event"]
        fmt = self.state["flag_format"]

        shimmer = KryptShimmer(engine=eng) if self.con is not None else None
        result_box: dict[str, Any] = {}

        def on_progress(stage: str, info: dict[str, Any]) -> None:
            if shimmer:
                shimmer.update(stage, str((info or {}).get("message") or ""))

        def worker_fn() -> None:
            try:
                if eng in ("off", "triage", "local"):
                    if shimmer:
                        shimmer.update("triage", "running deterministic triage...")
                    res = gui_server.solve(
                        target=target,
                        description=briefing,
                        use_ai=(eng == "local"),
                        category=cat,
                        event=ev,
                        engine="local" if eng == "local" else "triage",
                        flag_format=fmt,
                    )
                elif eng == "god":
                    from .god import GodSolver
                    auto_sub = bool(get_scoreboard_config().get("auto_submit", False))
                    res = GodSolver(
                        event=ev or "god-tier",
                        flag_format=fmt,
                        auto_submit=auto_sub,
                        on_progress=on_progress,
                    ).solve(target=target, briefing=briefing, category=cat, flag_format=fmt)
                elif eng == "swarm":
                    if shimmer:
                        shimmer.update("swarm", "coordinating domain specialists...")
                    from .swarm import get_swarm
                    res = get_swarm(ev, fmt).solve(target, briefing, cat, fmt)
                elif eng == "all":
                    if shimmer:
                        shimmer.update("race", "triage + local GPU + parallel AI...")
                    res = gui_server.escalate(target, briefing, cat, ev, fmt)
                else:
                    if shimmer:
                        shimmer.update(eng, f"running {eng} agent...")
                    res = gui_server.deep(target, briefing, eng, cat, ev, fmt)
                result_box["res"] = gui_server._normalize_deep_result(res, target, briefing, cat)
            except Exception as exc:
                result_box["res"] = {"error": f"{type(exc).__name__}: {exc}"}

        th = threading.Thread(target=worker_fn, daemon=True)
        th.start()
        if self.con is not None and shimmer is not None:
            with Live(shimmer, console=self.con, refresh_per_second=14, transient=True):
                while th.is_alive():
                    th.join(timeout=0.08)
        else:
            th.join()

        return result_box.get("res", {"error": "hunt aborted"})

    def _render_result(self, res: dict[str, Any]) -> None:
        if res.get("error"):
            self._print(Panel(Text(f"✖ {res['error']}", style=ERR_C), border_style=ERR_C) if self.con else f"ERROR: {res['error']}")
            return

        flags = res.get("flags") or []
        steps = res.get("steps") or []
        t = res.get("target") or {}
        self.last_markdown = res.get("markdown") or ""

        if flags:
            self.last_flag = flags[0]["flag"]
            copied = _copy_clipboard(self.last_flag)
            if self.con is not None:
                body = Table.grid(padding=(0, 1))
                body.add_column()
                for idx, f in enumerate(flags[:5], 1):
                    conf = f.get("confidence", 0)
                    src = f.get("source", "?")
                    kind = f.get("kind", "flag")
                    prefix = "★ " if idx == 1 else "  "
                    body.add_row(Text.assemble(
                        (prefix, f"bold {OK_C}"),
                        (f["flag"], f"bold {FG}"),
                        (f"   conf {conf} · {kind} · {src}", MUTE),
                    ))
                if copied:
                    body.add_row(Text("  copied top flag to clipboard", style=DIM))
                self.con.print(Panel(
                    body,
                    title=Text(" ◆ FLAG CAPTURED ", style=f"bold {OK_C}"),
                    border_style=OK_C,
                    box=rbox.DOUBLE,
                    padding=(0, 1),
                ))
            else:
                for f in flags:
                    print(f"FLAG: {f['flag']} (conf {f.get('confidence')}, via {f.get('source')})")
        else:
            if self.con is not None:
                self.con.print(Panel(
                    Text("No verified flag in this pass. Try /god, /swarm, /engine claude, or inspect steps below.", style=WARN_C),
                    title=Text(" ◈ NO FLAG YET ", style=f"bold {WARN_C}"),
                    border_style=WARN_C,
                ))
            else:
                print("No flag found.")

        if self.con is not None:
            meta = f"vector: {t.get('kind', '?')}/{t.get('subkind', '?')}  ·  steps: {len(steps)}"
            if res.get("duration") is not None:
                meta += f"  ·  time: {res['duration']}s"
            if res.get("workdir"):
                meta += f"  ·  workdir: {res['workdir']}"
            self.con.print(Text("  " + meta, style=DIM))

            if steps:
                tbl = Table(box=rbox.SIMPLE, border_style=LINE, header_style=f"bold {FG2}", show_edge=False)
                tbl.add_column("Step", style=CYAN, no_wrap=True)
                tbl.add_column("Summary", style=FG2)
                tbl.add_column("Flags", justify="right", style=OK_C, no_wrap=True)
                for st in steps:
                    nf = len(st.get("flags") or [])
                    tbl.add_row(str(st.get("step", "")), str(st.get("summary", ""))[:76], str(nf) if nf else "·")
                self.con.print(tbl)

                # Print rich details for steps that yielded flags, web fingerprints, or AI output
                for st in steps:
                    sname = str(st.get("step", ""))
                    out = (st.get("output") or "").strip()
                    if out and (st.get("flags") or sname in ("web-fingerprint", "magic-decode", "rsa-attacks", "symbolic_crackme", "r2-analysis") or sname.startswith("deep-agent")):
                        self.con.print(Panel(Text(out[:1400], style=FG2), title=f" {sname} ", border_style=LINE, padding=(0, 1)))
        if res.get("saved") and res["saved"].get("solve_id"):
            self._print(Text(f"  ★ Saved to Vault ({self.state['event']}) · solve id: {res['saved']['solve_id']}", style=OK_C) if self.con else "Saved to Vault.")

    def _cmd_help(self) -> None:
        if self.con is None:
            for k, v in COMMANDS.items():
                print(f"{k:14s} {v}")
            return
        tbl = Table(box=rbox.ROUNDED, border_style=LINE, title=Text(" KRYPT TUI Commands ", style=f"bold {CYAN}"))
        tbl.add_column("Command", style=f"bold {FG}")
        tbl.add_column("Description", style=FG2)
        for k, v in COMMANDS.items():
            tbl.add_row(k, v)
        self.con.print(tbl)

    def _cmd_solvers(self) -> None:
        auto_discover()
        reg = sorted(get_registry().values(), key=lambda s: (-s.priority, s.name))
        if self.con is None:
            for s in reg:
                print(f"{s.name} [{s.category}] p={s.priority}: {s.description}")
            return
        tbl = Table(box=rbox.ROUNDED, border_style=LINE, title=Text(f" Registered Plugin Solvers ({len(reg)}) ", style=f"bold {CYAN}"))
        tbl.add_column("Plugin", style=f"bold {FG}")
        tbl.add_column("Category", style=CYAN)
        tbl.add_column("Pri", justify="right", style=MUTE)
        tbl.add_column("Extensions / Match", style=DIM)
        tbl.add_column("Description", style=FG2)
        for s in reg:
            exts = ", ".join(s.match_ext) if s.match_ext else ("custom" if s.match_fn else "category")
            tbl.add_row(s.name, s.category.upper(), str(s.priority), exts, s.description[:60])
        self.con.print(tbl)

    def _cmd_vault(self, arg: str) -> None:
        arg = arg.strip()
        if arg and re.fullmatch(r"[0-9a-f]{6,32}", arg):
            md = vault.get_writeup(arg)
            if not md:
                self._print(Text(f"Writeup '{arg}' not found.", style=WARN_C) if self.con else "Not found.")
                return
            self.last_markdown = md
            if self.con is not None:
                self.con.print(Panel(Markdown(md), title=f" Vault Writeup {arg} ", border_style=LINE))
            else:
                print(md)
            return

        data = vault.list_events()
        evs = data.get("events", [])
        if self.con is None:
            for e in evs:
                print(f"{e['name']} ({len(e.get('solves', []))} solves)")
            return
        if not evs:
            self.con.print(Text("  Vault is empty.", style=DIM))
            return
        tbl = Table(box=rbox.ROUNDED, border_style=LINE, title=Text(" Vault Solves ", style=f"bold {CYAN}"))
        tbl.add_column("ID", style=MUTE)
        tbl.add_column("Event", style=CYAN)
        tbl.add_column("Flag", style=f"bold {OK_C}")
        tbl.add_column("Cat", style=FG2)
        tbl.add_column("Engine", style=DIM)
        tbl.add_column("Target", style=DIM)
        for ev in evs:
            if arg and arg.lower() not in ev["name"].lower():
                continue
            for s in reversed(ev.get("solves", [])):
                tbl.add_row(s.get("id", ""), ev["name"], s.get("flag", ""), s.get("category", ""), s.get("engine", ""), os.path.basename(s.get("target", "") or ""))
        self.con.print(tbl)
        self.con.print(Text("  Tip: type /vault <solve_id> to view full writeup.", style=DIM))

    def _cmd_worker(self, arg: str) -> None:
        from .worker import get_worker
        parts = arg.split()
        sub = parts[0].lower() if parts else "status"
        w = get_worker(self.state["event"] or "default")

        if sub == "start":
            w.event = self.state["event"] or "default"
            w.escalate_engine = self.state["engine"]
            w.flag_format = self.state["flag_format"]
            w.start()
            self._print(Text(f"  ✓ Worker started (event={w.event}, engine={w.escalate_engine})", style=OK_C) if self.con else "Worker started.")
        elif sub == "stop":
            w.stop()
            self._print(Text("  Worker stopped.", style=WARN_C) if self.con else "Worker stopped.")
        elif sub == "clear":
            w.clear_queue()
            self._print(Text("  Worker queue cleared.", style=DIM) if self.con else "Queue cleared.")
        elif sub == "sync":
            res = w.sync_scoreboard()
            msg = f"Synced {res.get('enqueued', 0)} new challenge(s)" if res.get("ok") else f"Sync failed: {res.get('error')}"
            self._print(Text("  " + msg, style=OK_C if res.get("ok") else ERR_C) if self.con else msg)
        elif sub == "strategy" and len(parts) > 1 and parts[1] in ("fifo", "easy-first", "high-points"):
            w.strategy = parts[1]
            self._print(Text(f"  Worker strategy set to {w.strategy}", style=CYAN) if self.con else w.strategy)
        elif sub == "add" and len(parts) > 1:
            t = w.enqueue(target=" ".join(parts[1:]), category=self.state["category"])
            self._print(Text(f"  + Enqueued {t.name} ({t.id})", style=OK_C) if self.con else f"Enqueued {t.id}")
        elif sub == "queue":
            q = w.get_queue()
            if self.con is None:
                print(q)
                return
            tbl = Table(box=rbox.SIMPLE, border_style=LINE, title=f"Worker Queue ({len(q)})")
            tbl.add_column("ID", style=MUTE)
            tbl.add_column("Name", style=FG)
            tbl.add_column("Cat", style=CYAN)
            tbl.add_column("Pts", justify="right")
            tbl.add_column("Status", style=WARN_C)
            for t in q:
                tbl.add_row(t["id"], t["name"], t["category"], str(t["points"]), t["status"])
            self.con.print(tbl)
            return

        st = w.status()
        if self.con is not None:
            self.con.print(Text(
                f"  Worker: {st['state'].upper()} · strategy={st['strategy']} · solved={st['solves_count']} (+{st['total_points']} pts) · queue={st['queue_length']}",
                style=FG2,
            ))
        else:
            print(st)

    def _cmd_watch(self, arg: str) -> None:
        from .watch import FlagWatcher
        parts = arg.split()
        sub = parts[0].lower() if parts else "status"
        if sub == "stop":
            if self._watcher:
                self._watcher.stop()
                self._watcher = None
                self._print(Text("  Watch stopped.", style=WARN_C) if self.con else "Watch stopped.")
            else:
                self._print(Text("  No active TUI watch.", style=DIM) if self.con else "Not watching.")
            return
        if sub == "start" or (sub not in ("status", "stop") and os.path.isdir(os.path.expanduser(arg))):
            dir_arg = " ".join(parts[1:]) if sub == "start" else arg
            d = os.path.abspath(os.path.expanduser(dir_arg.strip() or "~/Downloads"))
            if not os.path.isdir(d):
                self._print(Text(f"  Not a directory: {d}", style=ERR_C) if self.con else f"Not a directory: {d}")
                return
            if self._watcher:
                self._watcher.stop()

            def on_find(rec):
                for f in rec.get("flags", []):
                    self.last_flag = f["flag"]
                    self._print(Text(f"\n  🚩 WATCH HIT ({os.path.basename(rec['path'])}): {f['flag']}", style=f"bold {OK_C}"))

            self._watcher = FlagWatcher([d], deep=False, event=self.state["event"], on_find=on_find)
            self._watcher.start_thread()
            self._print(Text(f"  ● Watching {d} in background", style=OK_C) if self.con else f"Watching {d}")
            return
        if self._watcher:
            st = self._watcher.status()
            self._print(Text(f"  Watch running: {st['dirs']} · scanned={st['scanned']} · flags={st['count']}", style=FG2))
        else:
            self._print(Text("  Watch idle. Run: /watch start ~/Downloads", style=DIM))

    def _cmd_scoreboard(self, arg: str) -> None:
        parts = arg.split()
        sub = parts[0].lower() if parts else "status"
        if sub == "connect" and len(parts) >= 4:
            plat, url, tok = parts[1], parts[2], parts[3]
            sb = Scoreboard(url=url, token=tok, platform=plat)
            conn = sb.test_connection()
            if conn.get("ok"):
                save_scoreboard_config(platform=plat, url=url, token=tok, auto_submit=True)
                self._print(Text(f"  ✓ Connected to {plat.upper()} @ {url} (user: {conn.get('user')})", style=OK_C))
            else:
                self._print(Text(f"  ✖ Connection failed: {conn.get('error')}", style=ERR_C))
            return
        if sub == "sync":
            self._cmd_worker("sync")
            return
        cfg = get_scoreboard_config()
        if not cfg.get("url"):
            self._print(Text("  Scoreboard not configured. Use: /scoreboard connect ctfd https://ctf.example.com <token>", style=DIM))
            return
        conn = get_scoreboard().test_connection()
        msg = f"  Scoreboard {cfg['platform'].upper()} @ {cfg['url']}: {'ONLINE (' + str(conn.get('user', '')) + ')' if conn.get('ok') else conn.get('error')}"
        self._print(Text(msg, style=OK_C if conn.get("ok") else WARN_C))

    def _cmd_gui(self) -> None:
        import urllib.request
        port = int(os.environ.get("CTF_GUI_PORT", "8777"))
        url = f"http://127.0.0.1:{port}"
        up = False
        try:
            with urllib.request.urlopen(url + "/api/health", timeout=0.6) as r:
                up = r.status == 200
        except Exception:
            up = False
        if not up:
            root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            srv = os.path.join(root, "gui", "server.py")
            subprocess.Popen([sys.executable, srv], cwd=os.path.join(root, "gui"),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            time.sleep(0.4)
        self._print(Text(f"  ◆ KRYPT Web GUI live at {url}", style=f"bold {CYAN}") if self.con else url)

    def _cmd_plan(self, arg: str) -> None:
        from .planner import build_plan
        tgt, brief = _parse_hunt_input(arg)
        plan = build_plan(
            target=tgt,
            briefing=brief,
            category=self.state["category"],
            flag_format=self.state["flag_format"],
        )
        if self.con is None:
            print(plan.summary())
            return
        tbl = Table(box=rbox.ROUNDED, border_style=LINE, title=Text(f" Task Plan ({plan.profile.category.upper()}) ", style=f"bold {CYAN}"))
        tbl.add_column("Tier", style=CYAN, no_wrap=True)
        tbl.add_column("Tool", style=f"bold {FG}")
        tbl.add_column("Rationale", style=FG2)
        tbl.add_column("Perm", style=DIM, no_wrap=True)
        for st in plan.steps:
            tbl.add_row(st.tier, st.tool, st.rationale[:72], st.requires_permission)
        self.con.print(tbl)

    def _cmd_mcp(self, arg: str) -> None:
        from .mcp_hub import get_mcp_hub
        hub = get_mcp_hub()
        parts = arg.split()
        sub = parts[0].lower() if parts else "list"
        if sub == "tools" and len(parts) > 1:
            res = hub.list_tools(parts[1])
            if not res.get("ok"):
                self._print(Text(f"  ✖ {res.get('error')}", style=ERR_C) if self.con else res.get("error"))
                return
            tools = res.get("tools", [])
            if self.con is None:
                print([t["name"] for t in tools])
                return
            tbl = Table(box=rbox.SIMPLE, border_style=LINE, title=f"MCP Tools: {parts[1]} ({len(tools)})")
            tbl.add_column("Tool", style=CYAN)
            tbl.add_column("Description", style=FG2)
            for t in tools[:40]:
                tbl.add_row(t["name"], (t.get("description") or "")[:72])
            self.con.print(tbl)
            return
        srvs = hub.list_servers(check_health=(sub == "check"))
        if self.con is None:
            for s in srvs:
                print(s["name"], s["ready"], s["reason"])
            return
        tbl = Table(box=rbox.ROUNDED, border_style=LINE, title=Text(" MCP Ecosystem ", style=f"bold {CYAN}"))
        tbl.add_column("Server", style=f"bold {FG}")
        tbl.add_column("Tier", style=CYAN)
        tbl.add_column("Status", style=FG2)
        tbl.add_column("Description", style=DIM)
        for s in srvs:
            st_txt = f"✓ {s['reason']}" if s["ready"] else f"○ {s['reason']}"
            tbl.add_row(s["name"], s["permission_tier"], st_txt, s["description"][:54])
        self.con.print(tbl)

    def _cmd_triggers(self) -> None:
        from .automation import get_automation_engine
        st = get_automation_engine().status()
        if self.con is None:
            print(st)
            return
        tbl = Table(box=rbox.ROUNDED, border_style=LINE, title=Text(" Automation Triggers ", style=f"bold {CYAN}"))
        tbl.add_column("Rule", style=f"bold {FG}")
        tbl.add_column("Event", style=CYAN)
        tbl.add_column("Action", style=FG2)
        tbl.add_column("Perm", style=DIM)
        tbl.add_column("State", style=OK_C)
        for r in st["rules"]:
            tbl.add_row(r["id"], r["event"], r["action"], r["require_permission"], "ON" if r["enabled"] else "OFF")
        self.con.print(tbl)

    def handle_line(self, raw: str) -> bool:
        """Process one user input line. Returns False when user wants to exit."""
        s = (raw or "").strip()
        if not s:
            return True

        self._echo_user(s if len(s) <= 220 else s[:217] + "…")

        if s.startswith("/"):
            head, _, arg = s.partition(" ")
            cmd = head.lower()
            arg = arg.strip()

            if cmd in ("/quit", "/exit", "/q"):
                return False
            if cmd == "/help":
                self._cmd_help()
                return True
            if cmd == "/clear":
                if self.con is not None:
                    self.con.clear()
                self._show_welcome()
                return True
            if cmd == "/solvers":
                self._cmd_solvers()
                return True
            if cmd == "/doctor":
                from . import doctor
                doctor.run()
                return True
            if cmd == "/plan":
                if not arg:
                    self._print(Text("  Usage: /plan <target path | URL | ciphertext>", style=DIM))
                    return True
                self._cmd_plan(arg)
                return True
            if cmd == "/mcp":
                self._cmd_mcp(arg)
                return True
            if cmd == "/triggers":
                self._cmd_triggers()
                return True
            if cmd == "/vault":
                self._cmd_vault(arg)
                return True
            if cmd == "/worker":
                self._cmd_worker(arg)
                return True
            if cmd == "/watch":
                self._cmd_watch(arg)
                return True
            if cmd == "/scoreboard":
                self._cmd_scoreboard(arg)
                return True
            if cmd == "/gui":
                self._cmd_gui()
                return True
            if cmd == "/copy":
                what = self.last_markdown if arg.lower() == "md" else self.last_flag
                if _copy_clipboard(what):
                    self._print(Text("  ✓ Copied to clipboard.", style=OK_C) if self.con else "Copied.")
                else:
                    self._print(Text("  Nothing to copy (or no clipboard utility found).", style=WARN_C) if self.con else "Copy failed.")
                return True
            if cmd == "/submit":
                toks = arg.split()
                if not toks:
                    self._print(Text("  Usage: /submit <flag> [challenge_id]", style=DIM))
                    return True
                res = get_scoreboard().submit_flag(toks[0], challenge_id=toks[1] if len(toks) > 1 else "")
                st = res.get("status", "?")
                self._print(Text(f"  Scoreboard verdict: {st.upper()} — {res.get('message', '')}",
                                 style=OK_C if st == "correct" else WARN_C))
                return True
            if cmd == "/engine":
                if not arg:
                    idx = ENGINES.index(self.state["engine"]) if self.state["engine"] in ENGINES else 0
                    self.state["engine"] = ENGINES[(idx + 1) % len(ENGINES)]
                elif arg.lower() in ENGINES:
                    self.state["engine"] = arg.lower()
                else:
                    self._print(Text(f"  Unknown engine '{arg}'. Choose: {', '.join(ENGINES)}", style=ERR_C))
                    return True
                self._print(Text(f"  Engine -> {self.state['engine'].upper()}", style=CYAN))
                return True
            if cmd == "/cat":
                if arg.lower() in CATEGORIES:
                    self.state["category"] = arg.lower()
                    self._print(Text(f"  Domain -> {self.state['category'].upper()}", style=CYAN))
                else:
                    self._print(Text(f"  Categories: {', '.join(CATEGORIES)}", style=DIM))
                return True
            if cmd == "/fmt":
                self.state["flag_format"] = "" if arg.lower() in ("clear", "none", "reset") else arg
                self._print(Text(f"  Flag format -> {self.state['flag_format'] or '(auto)'}", style=CYAN))
                return True
            if cmd == "/event":
                if arg:
                    self.state["event"] = arg
                self._print(Text(f"  Event -> {self.state['event']}", style=CYAN))
                return True
            if cmd in ("/hunt", "/god", "/swarm", "/triage"):
                if not arg:
                    self._print(Text(f"  Usage: {cmd} <target path | URL | host:port | ciphertext>", style=DIM))
                    return True
                eng_map = {"/hunt": "", "/god": "god", "/swarm": "swarm", "/triage": "off"}
                tgt, brief = _parse_hunt_input(arg)
                res = self._execute_hunt(tgt, brief, engine_override=eng_map[cmd])
                self._render_result(res)
                return True

            self._print(Text(f"  Unknown command '{cmd}'. Type /help.", style=ERR_C) if self.con else f"Unknown command: {cmd}")
            return True

        # Plain target / briefing hunt
        tgt, brief = _parse_hunt_input(s)
        res = self._execute_hunt(tgt, brief)
        self._render_result(res)
        return True

    def run(self) -> int:
        self._show_welcome()
        box = KryptInputBox(self.state, self._history_path) if (HAS_PT and sys.stdin.isatty()) else None
        try:
            while True:
                try:
                    raw = box.ask() if box is not None else input("krypt> ")
                except (EOFError, KeyboardInterrupt):
                    break
                if raw is None:
                    break
                if not self.handle_line(raw):
                    break
        finally:
            if self._watcher:
                self._watcher.stop()
        if self.con is not None:
            self.con.print(Text("  ◆ KRYPT session closed.", style=DIM))
        return 0


def run_tui(
    engine: str = "all",
    category: str = "auto",
    event: str = "default",
    flag_format: str = "",
) -> int:
    """Launch the interactive KRYPT Terminal UI."""
    return KryptTUI(engine=engine, category=category, event=event, flag_format=flag_format).run()
