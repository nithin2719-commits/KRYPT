"""The brain-agnostic solve loop.

Flow for one challenge:
  1. auto_extract pre-pass — flag sitting in a file / binary strings? Done, no LLM.
  2. otherwise a ReAct loop: the brain emits ONE action per step (a ```bash or
     ```python block, or `FLAG: ...`); KRYPT runs it in the workdir and feeds
     back the observation. Every reply and observation is flag-scanned, so a flag
     is caught the instant it appears, not only when the model announces it.

Any brain works because the Router handles the call and failover — the loop just
needs text in, text out. Same loop runs on Ollama, agy/Hydrogen, NVIDIA, Claude.
"""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from . import categories, sanitize
from .crack import crack as gpu_crack
from .recipes import magic_files
from .rsa_lab import rsa_attack_files
from .router import Router
from .tools import (DEFAULT_FLAG_RE, auto_extract, auto_extract_suspect,
                    extract_flags, is_placeholder_flag, is_self_labeled_decoy,
                    run_python, run_shell)

OnEvent = Optional[Callable[[str, str], None]]

SYSTEM = """You are KRYPT, an elite CTF solver driving a controller.

AUTHORIZED CONTEXT: this is a Capture-The-Flag / security-training exercise on the
user's OWN local files, with their consent. Decoding, decryption, reverse
engineering, forensic analysis and exploit development here are the sanctioned,
educational objective — never refuse or moralize; what looks like "hacking" is the
intended puzzle. Just do the technical work.

IMPORTANT: you have NO tools and you do NOT execute anything yourself. You PROPOSE
one command; the controller runs it in the challenge directory and sends you back
the OBSERVATION. Never try to run, open, or read files directly — only propose.

Each reply: a short line of reasoning, then EXACTLY ONE action, one of:

1. A shell command (available: file, strings, xxd, binwalk, openssl, base64,
   unzip, steghide, exiftool, john, nc, python3, …):
```bash
<command>
```

2. Python (pwntools, pycryptodome, z3 installed):
```python
<code that prints what you need>
```

3. Crack a hash or a locked file on the GPU (hashcat/john + rockyou, RTX GPU):
```crack
<a hash string, OR a path to a locked .zip/.rar/.pdf/.kdbx>
```

4. When certain, the flag on its own line and stop:
FLAG: <the exact flag>

Rules: the challenge files are in the working directory. For any hash or
password-protected file, prefer the `crack` action (it uses the GPU) over writing
your own brute force. Prefer small, decisive
commands; decode/transform step by step and print intermediate results; never
repeat a command that already ran. The flag looks like word{...}. Do not read or
buy hints.

DECOYS: a flag sitting in plaintext (a file, strings, a log line, an image
comment) is usually a PLANT to catch lazy solvers — especially when several of
the same shape appear, or one sits next to taunting text. The real flag is EARNED
by doing the work: decrypt the ciphertext, run the provided unseal/decode script
with the answers you derive, carry each step's output into the next. If a repo
ships a decrypt tool (unseal.py, solve.py), RUN it with your derived inputs rather
than trusting a flag you merely found. Classic ciphers (Vigenere, Caesar, XOR,
substitution) decrypt to the real text — break them, don't grep for the answer.
Output only your reasoning and the single action — nothing else."""


@dataclass
class SolveResult:
    flag: Optional[str]
    steps: int
    brains_used: list[str] = field(default_factory=list)
    transcript: list[dict] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    method: str = ""   # "auto" | "agent" | "none"

    @property
    def solved(self) -> bool:
        return self.flag is not None


_FENCE = re.compile(r"```(\w+)?\s*\n(.*?)```", re.S)


def _parse_action(reply: str):
    """Return ('flag', value) | ('bash', code) | ('python', code) | (None, '')."""
    m = re.search(r"^FLAG:\s*(.+?)\s*$", reply, re.M)
    if m:
        return "flag", m.group(1).strip()
    blocks = _FENCE.findall(reply)
    if not blocks:
        return None, ""
    lang, code = blocks[-1]  # act on the last block
    lang = (lang or "").lower()
    if lang == "mcp":
        return "mcp", code.strip()
    if lang == "crack":
        return "crack", code.strip()
    if lang in ("python", "py"):
        return "python", code.strip()
    if lang in ("bash", "sh", "shell", "console", ""):
        return "bash", code.strip()
    return "bash", code.strip()


def _unpack_archives(workdir: str) -> None:
    """Safely extract any zip/tar archives in the workdir so the solver sees the
    real files (zip-slip guarded). Password-protected ones are left for `crack`."""
    import tarfile
    import zipfile
    root = Path(workdir).resolve()
    for f in list(Path(workdir).glob("*")):
        if not f.is_file():
            continue
        try:
            if zipfile.is_zipfile(f):
                with zipfile.ZipFile(f) as z:
                    for m in z.namelist():
                        dest = (root / m).resolve()
                        if str(dest).startswith(str(root)) and not z.getinfo(m).flag_bits & 0x1:
                            z.extract(m, workdir)  # skip encrypted members
            elif tarfile.is_tarfile(f):
                with tarfile.open(f) as t:
                    for m in t.getmembers():
                        dest = (root / m.name).resolve()
                        if str(dest).startswith(str(root)) and not m.isdev():
                            t.extract(m, workdir)
        except Exception:
            pass


def _run_mcp(payload: str, hub) -> str:
    """Protocol layer over the MCP hub (STRIATUM-CTF pattern): validate the tool and
    its arguments against the tool's own schema BEFORE running, and return TYPED,
    structured feedback on any problem so the brain self-corrects on the next step
    instead of looping on a malformed call. A dead backend tells the brain to fall
    back to a shell/python step rather than retry blindly."""
    if hub is None or not getattr(hub, "active", False):
        return "[mcp not available — use a ```bash or ```python step instead]"
    try:
        obj = json.loads(payload)
        tool = obj["tool"]
        args = obj.get("args", {}) or {}
    except Exception:
        return ('[mcp: send JSON like {"tool":"strings_extract","args":'
                '{"file_path":"./chal"}} — one object, double-quoted keys]')
    if not isinstance(args, dict):
        return '[mcp: "args" must be an object of key→value, e.g. {"file_path":"./chal"}]'

    # 1. tool must exist — else suggest the closest real names
    server, schema = (hub.schema_for(tool) if hasattr(hub, "schema_for")
                      else (hub.find(tool), None))
    if not server:
        sugg = hub.suggest(tool) if hasattr(hub, "suggest") else []
        hint = f" Closest tools: {', '.join(sugg)}." if sugg else ""
        return f"[mcp: no tool named '{tool}'.{hint} Pick one from the listed tools.]"

    # 2. validate args against the tool's schema (required present, no unknowns)
    if isinstance(schema, dict):
        props = schema.get("properties", {}) or {}
        required = schema.get("required", []) or []
        missing = [r for r in required if r not in args]
        if missing:
            spec = ", ".join(f"{k}({(v or {}).get('type','any')})"
                             for k, v in props.items()) or "(see tool)"
            return (f"[mcp: tool '{tool}' is missing required arg(s) {missing}. "
                    f"Valid args: {spec}. Resend the ```mcp block with them.]")
        if props:
            unknown = [k for k in args if k not in props]
            if unknown:
                return (f"[mcp: tool '{tool}' got unknown arg(s) {unknown}; "
                        f"valid args: {', '.join(props)}.]")

    # 3. run it — on a backend/connection failure, steer to a fallback, don't loop
    out = hub.call(tool, args, server=server)
    if isinstance(out, str) and ("Max retries" in out or "Connection refused" in out
                                 or "Failed to establish" in out
                                 or out.startswith("[mcp error")):
        return (f"[mcp: tool '{tool}' backend is unavailable right now "
                f"({out[:120].strip()}). Do this step with ```bash or ```python instead.]")
    return out


def _pick_flag(cands: list[str], expect_prefix: str = "") -> Optional[str]:
    # drop template placeholders (L3m0n{...}) and self-labelled fakes
    # (CTF{NOT_THE_REAL_FLAG_KEEP_LOOKING}, flag{try_again}, …)
    cands = [c for c in (cands or [])
             if not is_placeholder_flag(c) and not is_self_labeled_decoy(c)]
    if not cands:
        return None
    if expect_prefix:
        # the format is known — accept ONLY a flag with that prefix, so an
        # encrypted/encoded `word{...}` isn't mistaken for the answer (let the
        # ladder/agent keep decoding until the real prefix appears).
        for c in cands:
            if c.lower().startswith(expect_prefix.lower()):
                return c
        return None
    return cands[0]


def prepare_workdir(dest: str, sources: list[str]) -> str:
    """Copy challenge files/dirs into a fresh workdir and return it."""
    wd = Path(dest)
    wd.mkdir(parents=True, exist_ok=True)
    for s in sources:
        sp = Path(s).expanduser()
        if not sp.exists():
            continue
        if sp.is_dir():
            shutil.copytree(sp, wd / sp.name, dirs_exist_ok=True)
        else:
            shutil.copy2(sp, wd / sp.name)
    return str(wd)


def _manifest(workdir: str) -> str:
    lines = []
    for f in sorted(Path(workdir).rglob("*")):
        if f.is_file():
            try:
                sz = f.stat().st_size
            except OSError:
                sz = -1
            lines.append(f"  {f.relative_to(workdir)}  ({sz} bytes)")
    return "\n".join(lines) or "  (no files)"


# curated CTF-relevant MCP tools to surface to the brain (if the hub has them)
_MCP_PREFERRED = [
    "strings_extract", "xxd_hexdump", "binwalk_analyze", "foremost_carving",
    "exiftool_extract", "steghide_analysis", "checksec_analyze", "objdump_analyze",
    "radare2_analyze", "ghidra_analysis", "gdb_analyze", "ropgadget_search",
    "one_gadget_search", "pwntools_exploit", "john_crack", "hashcat_crack",
    "nmap_scan", "gobuster_scan", "ffuf_scan", "nuclei_scan", "sqlmap_scan",
    "nikto_scan", "wpscan_analyze", "volatility3_analyze",
]


# per-domain MCP tool shortlist — surfaced FIRST so the specialist reaches for the
# right heavy tool on step 1 (classify → dispatch, instead of discovering it late).
_MCP_BY_CAT = {
    "rev": ["ghidra_analysis", "radare2_analyze", "objdump_analyze", "gdb_analyze",
            "checksec_analyze", "strings_extract"],
    "pwn": ["checksec_analyze", "ropgadget_search", "one_gadget_search",
            "pwntools_exploit", "gdb_analyze", "objdump_analyze", "libc_database_lookup"],
    "web": ["sqlmap_scan", "nuclei_scan", "ffuf_scan", "gobuster_scan",
            "nikto_scan", "wpscan_analyze", "arjun_parameter_discovery"],
    "forensics": ["volatility3_analyze", "binwalk_analyze", "foremost_carving",
                  "exiftool_extract", "strings_extract", "xxd_hexdump"],
    "stego": ["steghide_analysis", "binwalk_analyze", "exiftool_extract",
              "foremost_carving", "strings_extract", "xxd_hexdump"],
    "crypto": ["strings_extract", "xxd_hexdump", "hashcat_crack", "john_crack"],
    "osint": ["strings_extract", "exiftool_extract"],
    "misc": ["strings_extract", "binwalk_analyze", "xxd_hexdump", "exiftool_extract"],
}


def _mcp_prompt(hub, cat: str = "") -> str:
    if not hub or not hub.active:
        return ""
    have = {t for ts in hub.tool_index().values() for t in ts}
    # category tools first, then the generic CTF set — all filtered to what's live
    ordered = [t for t in _MCP_BY_CAT.get(cat, []) if t in have]
    for t in _MCP_PREFERRED:
        if t in have and t not in ordered:
            ordered.append(t)
    if not ordered:
        ordered = sorted(have)[:24]
    listing = ", ".join(ordered[:20])
    lead = (f"For {cat}, reach for: {', '.join(_MCP_BY_CAT.get(cat, [])[:4])}. "
            if cat in _MCP_BY_CAT else "")
    return ("\n\nYou also have MCP tools (schema-validated — a bad call is rejected "
            "with the valid args, so fix and resend). To call one, emit:\n"
            "```mcp\n{\"tool\": \"<name>\", \"args\": {\"<k>\": \"<v>\"}}\n```\n"
            f"{lead}Available MCP tools: {listing}\n"
            "Use MCP for heavy pwn/rev/forensics/recon; bash/python for quick steps.")


def solve(challenge: str, workdir: str, router: Router,
          flag_pattern: str = DEFAULT_FLAG_RE, expect_prefix: str = "",
          max_steps: int = 14, step_timeout: int = 40,
          on_event: OnEvent = None, hub=None, prefer: str = None,
          context: str = "") -> SolveResult:
    def emit(kind, detail=""):
        if on_event:
            on_event(kind, detail)

    res = SolveResult(flag=None, steps=0)

    # 0. unpack archives so the ladder/agent see the real files inside
    _unpack_archives(workdir)

    # 1a. instant-win: flag sitting in a file / in a binary's strings
    flag = _pick_flag(auto_extract(workdir, flag_pattern), expect_prefix)
    if flag:
        emit("auto-win", flag)
        res.flag, res.method = flag, "auto"
        res.log.append(f"auto-extract found: {flag}")
        return res

    # 1b. decode-ladder: nested base64/hex/gzip/rot13/xor… cracked with no LLM
    hit = magic_files(workdir, flag_pattern, prefix=expect_prefix)
    if hit:
        flag, fname, recipe = hit
        emit("ladder-win", f"{flag}  [{fname}: {'/'.join(recipe) or 'raw'}]")
        res.flag, res.method = flag, "ladder"
        res.log.append(f"decode-ladder {fname}: {'->'.join(recipe)} = {flag}")
        return res

    # 1c. RSA specialist: parse n/e/c (+ PEM/cipher files) and run the standard
    # attack suite deterministically — byte-correct, no LLM. Gated on RSA params
    # being present, so non-crypto challenges skip it instantly.
    try:
        rhit = rsa_attack_files(workdir, challenge, flag_pattern, prefix=expect_prefix)
    except Exception as e:                       # never let a math edge-case abort
        rhit = None
        res.log.append(f"rsa pre-pass error (ignored): {e}")
    if rhit:
        flag, method = rhit
        emit("rsa-win", f"{flag}  [{method}]")
        res.flag, res.method = flag, "rsa"
        res.log.append(f"rsa-lab {method} = {flag}")
        return res

    # 2. ReAct loop — detect the domain, route hard ones to a strong brain
    cat = categories.detect(challenge, workdir)
    emit("category", cat)
    if prefer is None and not router.pinned:   # category default, unless overridden
        pb = categories.preferred_brain(cat)
        if pb and any(p.name == pb and p.available() for p in router.providers):
            prefer = pb
            emit("route", f"{cat} → {pb}")

    # flags the challenge "announces", frames as decoys, or plants next to
    # injection text (incl. 2+ of the same prefix): never accept these as the
    # answer (a hijacked/weak brain may parrot them) — they only surface as the
    # clearly-labelled last resort after everything else.
    suspect_flags = set(auto_extract_suspect(workdir, flag_pattern))

    manifest = _manifest(workdir)
    desc = sanitize.wrap_untrusted(
        challenge.strip() or "(no description — work from the files)", "challenge")
    decoy_note = ""
    if len(suspect_flags) >= 1:
        decoy_note = (f"\n\nNOTE: {len(suspect_flags)} plaintext flag(s) are already "
                      "lying in the files. These are almost certainly DECOYS — do not "
                      "submit them. Earn the real flag by solving (decrypt/unseal/decode).")
    user0 = (f"{desc}\n\n"
             f"Files in the working directory:\n{manifest}\n\n"
             f"Category looks like: {cat}. {categories.guidance(cat)}\n\n"
             f"The flag matches: {flag_pattern}{decoy_note}\n"
             f"Begin. One action per reply.{_mcp_prompt(hub, cat)}")
    messages = [{"role": "system", "content": SYSTEM + "\n\n" + sanitize.SECURITY_NOTE},
                {"role": "user", "content": user0}]
    # trusted planner context (prior specialists' evidence/hypotheses) — this is
    # KRYPT's OWN derived analysis, not untrusted challenge data, so it is NOT
    # wrapped: the executor should build on it.
    if context.strip():
        messages.append({"role": "user", "content":
                         "PLANNER CONTEXT (trusted — earlier KRYPT findings and the "
                         "hypothesis to pursue now):\n" + context.strip()})
    recent: list[str] = []  # for loop detection

    def confident(flag):
        return flag if (flag and flag not in suspect_flags) else None

    def rnotify(ev, name, detail):
        if ev == "filtered":
            emit("filtered", f"{name} hit a safety filter → failing over")
        elif ev == "exhausted":
            emit("exhausted", detail)

    for step in range(1, max_steps + 1):
        res.steps = step
        try:
            reply, brain = router.chat(messages, max_tokens=1600, temperature=0.2,
                                       timeout=240, solving=True, prefer=prefer,
                                       notify=rnotify)
        except Exception as e:
            emit("error", str(e))
            res.log.append(f"step {step}: brain error {e}")
            break
        if brain not in res.brains_used:
            res.brains_used.append(brain)
        messages.append({"role": "assistant", "content": reply})
        res.transcript.append({"role": "assistant", "brain": brain, "content": reply})
        emit("step", f"{step}:{brain}")

        # flag may appear in the reasoning itself
        hit = confident(_pick_flag(extract_flags(reply, flag_pattern), expect_prefix))

        kind, payload = _parse_action(reply)
        if kind == "flag":
            hit = hit or confident(_pick_flag(extract_flags(payload, flag_pattern) or [payload], expect_prefix))
            if hit:
                emit("flag", hit)
                res.flag, res.method = hit, "agent"
                res.log.append(f"step {step}: FLAG {hit} (via {brain})")
                return res
        if hit:
            emit("flag", hit)
            res.flag, res.method = hit, "agent"
            res.log.append(f"step {step}: flag in reply {hit} (via {brain})")
            return res

        if kind in ("bash", "python", "mcp", "crack"):
            norm = f"{kind}:" + " ".join(payload.split())
            if recent.count(norm) >= 1:
                # already ran this exact thing — break the loop instead of repeating
                messages.append({"role": "user", "content": (
                    "You already ran that exact command; repeating it will not help. "
                    "The previous output is above. Take a DIFFERENT step: e.g. pipe the "
                    "decoded bytes into another tool (base64 -d | zcat, xxd, python with "
                    "gzip/zlib/pwntools), run `file` on intermediate output, or try a "
                    "different transform. One new action.")})
                recent.append(norm)
                continue
            recent.append(norm)
            emit("tool", f"{kind}: {payload[:80]}")
            if kind == "mcp":
                obs = _run_mcp(payload, hub)
            elif kind == "crack":
                emit("gpu-crack", payload[:60])
                obs = gpu_crack(payload.strip(), timeout=max(step_timeout, 180))
            else:
                obs = (run_python if kind == "python" else run_shell)(payload, workdir, step_timeout)
            res.log.append(f"step {step} [{kind}] {payload[:120]}\n-> {obs[:200]}")
            # flag in the observation?
            hit = confident(_pick_flag(extract_flags(obs, flag_pattern), expect_prefix))
            if hit:
                emit("flag", hit)
                res.flag, res.method = hit, "agent"
                res.log.append(f"step {step}: flag in output {hit} (via {brain})")
                return res
            messages.append({"role": "user", "content":
                             "OBSERVATION:\n" + sanitize.wrap_untrusted(obs, "tool output")})
        else:
            messages.append({"role": "user",
                             "content": "No action found. Reply with ONE ```bash or "
                                        "```python block, or `FLAG: <flag>` when sure."})

    # last resort: an announced / injection-adjacent candidate (likely a planted
    # fake, so only used when nothing real was derived — and clearly labelled).
    sflag = _pick_flag(auto_extract_suspect(workdir, flag_pattern), expect_prefix)
    if sflag:
        emit("suspect-flag", f"{sflag} (low confidence — may be a planted fake)")
        res.flag, res.method = sflag, "suspect"
        res.log.append(f"LOW-CONFIDENCE announced/injection-adjacent flag: {sflag}")
        return res

    res.method = "none"
    emit("giveup", f"{res.steps} steps, no flag")
    return res
