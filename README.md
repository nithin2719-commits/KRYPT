<div align="center">

<img src="assets/banner.png" alt="KRYPT — CTF triage and flag hunter" width="100%">

<br>

[![tests](https://img.shields.io/github/actions/workflow/status/nithin2719-commits/KRYPT/tests.yml?branch=main&label=tests&style=flat-square&color=111111)](https://github.com/nithin2719-commits/KRYPT/actions/workflows/tests.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-111111?style=flat-square&logo=python&logoColor=white)](#install)
[![deps](https://img.shields.io/badge/dependencies-stdlib%20only-111111?style=flat-square)](#install)
[![license](https://img.shields.io/badge/license-MIT-111111?style=flat-square)](LICENSE)

**Give it a file, a URL or a `host:port`. KRYPT works out what kind of challenge it is,
runs the right tools, unwraps every layer it finds, and hands you the flag with a writeup.**

[Screenshots](#screenshots) · [How it works](#how-it-works) · [Install](#install) · [Engines](#engines) · [Vault](#vault--writeups) · [Layout](#layout)

</div>

---

> [!IMPORTANT]
> **Authorized use only.** Point KRYPT at CTF material or at targets you have explicit
> permission to test.

## Why

Most CTF challenges open with the same ten minutes of busywork: `file`, `strings`,
`exiftool`, `binwalk`, try base64, try hex, try rockyou on the zip… KRYPT front-loads all
of those cheap wins into one pass, so your own reasoning (or an agent's) starts only where
the easy answers run out.

- **One input, every tool.** Category is detected automatically. Binaries, images, archives,
  pcaps, ciphertext, web targets and remote services each get their own triage.
- **Peels layers on its own.** A breadth-first "magic" decoder chains base64/32/58/62/85, hex,
  rot13/47, Caesar, Affine, Vigenère (crib-based), Baconian, Braille, atbash, Morse, gzip/zlib and XOR until a flag shows up.
- **Recursive hunt.** Every carved or extracted file goes back through the full pipeline,
  so nested challenges unravel without you.
- **Reads the challenge text.** Paste the briefing and KRYPT derives the flag format, sweeps
  the text itself for hidden flags, and primes the AI engines with it.
- **Escalates only when it has to.** The default engine runs free deterministic triage first
  and only calls a local model, an MCP agent or the API when the cheap stages come up empty.
- **Writes it up.** Every captured flag is saved to an event with a generated writeup that you
  can export as Markdown or PDF.

## Screenshots

<table>
<tr>
<td width="50%"><img src="assets/gui-boot.png" alt="KRYPT boot sequence"></td>
<td width="50%"><img src="assets/gui-home.png" alt="Target acquisition screen with a file attached, briefing, flag format, event, domain and engine selectors"></td>
</tr>
<tr>
<td align="center"><sub><b>Boot.</b> Glitch boot sequence while the backend comes up.</sub></td>
<td align="center"><sub><b>Target acquisition.</b> Attach a file, paste the briefing, set the flag format, pick an engine.</sub></td>
</tr>
</table>

<img src="assets/gui-flag.png" alt="A captured flag with the full triage log below it" width="100%">

<p align="center"><sub><b>Flag captured.</b> A hex → base64 → base32 chain unwrapped by <code>magic-decode</code>. Every step stays in the triage log.</sub></p>

<table>
<tr>
<td width="55%"><img src="assets/gui-writeup.png" alt="Auto-generated writeup in the vault"></td>
<td width="45%"><img src="assets/cli.png" alt="KRYPT CLI output finding the same flag"></td>
</tr>
<tr>
<td align="center"><sub><b>Vault writeup.</b> Generated deterministically, exportable as MD or PDF.</sub></td>
<td align="center"><sub><b>CLI.</b> Same pipeline, same flag, from the terminal.</sub></td>
</tr>
</table>

## How it works

```mermaid
flowchart LR
    A[file · URL · host:port<br/>+ optional briefing] --> B{detect}
    B --> C[generic triage<br/>file · strings · exiftool<br/>binwalk + entropy · carve]
    C --> D[category triage]
    D --> E[recursive hunt<br/>depth 2 · sha1 dedup]
    E -->|new files| C
    E --> F[aggregate + rank<br/>flag candidates]
    F --> G[report · vault · writeup]
```

1. **Detect.** `file`/MIME plus URL and host heuristics pick a category.
2. **Generic triage** (every file): `file`, `strings` (ASCII and UTF-16), `exiftool`, `binwalk`
   with entropy, embedded-file extraction, a flag-regex sweep over the raw bytes *and* over
   every tool's output, plus a **base64/hex decode sweep** that catches a flag encoded inside
   the file (`ZmxhZ3s…}` → `flag{…}`).
3. **Category triage:**

   | Category | What runs |
   |---|---|
   | binary (pwn / rev) | checksec, readelf, nm/objdump, radare2, ROPgadget, angr, **ret2win & ret2libc ROP scaffold** |
   | image (stego) | **QR / Barcode decoder**, **LSB bitplane extraction**, zsteg, steghide, stegseek + rockyou, EOF trailer overlay carving |
   | archive | 7z/unzip, detects `Encrypted=+` → **zip2john + rockyou** |
   | pcap | capinfos, tshark, **DNS exfiltration**, **HTTP objects**, **ICMP data tunnels**, **FTP/HTTP/SMTP credentials**, **TCP stream follow**, USB HID keystroke decoder |
   | pdf | pdftotext, `qpdf --qdf` stream recovery, pdfdetach / pdfimages |
   | text / data (crypto) | **magic BFS decoder**, Caesar brute, Affine brute, Vigenère crib recovery, Baconian, Base62/Braille, XOR, RSA solver, Brainfuck / Ook!, **Z3 symbolic constraint solver**, hashid, auto john |
   | osint | pulls usernames / emails / domains / phones from the briefing and runs sherlock, maigret, holehe, theHarvester, subfinder, phoneinfoga |
   | audio | metadata, strings, steghide on WAV, spectrogram render, **DTMF touch-tone demodulator**, **audio LSB extraction** |
   | url (web) | headers/body, common paths, forms, **JWT attack suite (alg:none & secret crack)**, **SSTI/SQLi automated prober**, whatweb, optional arjun |
   | host:port | banner grab plus benign auto-probes |

4. **Recursive hunt.** Carved and extracted members are re-run through the full pipeline.
5. **Aggregate.** Candidates are ranked by confidence and the top one is printed.

## Install

The triage core and the GUI are **pure Python standard library**. Nothing to `pip install`
to get started.

```bash
git clone https://github.com/nithin2719-commits/KRYPT.git ~/ctf-solver
cd ~/ctf-solver
./ctf --help
```

KRYPT drives the security tools already on your system: `binwalk`, `exiftool`, `steghide`,
`zsteg`, `john`, `radare2`, `tshark` and so on. Missing ones are skipped. They ship with
BlackArch and Kali, or can be installed with your package manager. The optional autonomous
solvers (angr, pwntools, z3, pycryptodome) are listed in [`requirements.txt`](requirements.txt).

## Usage

**GUI**

```bash
gui/launch.sh          # starts the backend on 127.0.0.1:8777 and opens an app window
```

Type a target, or drop or paste a file anywhere on the window to attach it. Add the
**challenge briefing** and **flag format**, pick an **engine**, then **HUNT** (or
<kbd>Ctrl</kbd>+<kbd>Enter</kbd>). On Hyprland, bind it to a key:

```ini
bind = ALT, T, exec, ~/ctf-solver/gui/launch.sh
```

**Interactive TUI (AGX / Claude style)**

```bash
./krypt                          # launches interactive KRYPT Terminal UI
./ctf tui                        # same — or just ./ctf in an interactive terminal
```

Type or drop any file path, URL, `host:port`, ciphertext, or multi-line briefing directly into the bordered prompt (`Alt+Enter` for newline, `Shift+Tab` to cycle engines, `/` for slash commands: `/god`, `/swarm`, `/worker`, `/watch`, `/vault`, `/solvers`, `/doctor`, `/gui`, `/scoreboard`, `/submit`).

**CLI**

```bash
./ctf ./challenge.bin            # binary (pwn / rev)
./ctf ./stego.png                # image
./ctf ./capture.pcap             # network
./ctf ./cipher.txt               # crypto / encodings
./ctf https://target/chal        # web (headers, stack/WAF fingerprint, cookies, SSTI/SQLi/LFI)
./ctf god ./hard_challenge       # APEX MULTI-TIER: parallel Z3, SageMath, deep forensics & swarm
./ctf ./chal --agent swarm       # multi-agent swarm orchestrator with shared blackboard
./ctf ./chal --agent pwn         # domain specialist (pwn, rev, crypto, web, forensics, osint)
./ctf ./chal --agent agy         # escalate to autonomous AI + 150 MCP security tools
./ctf ./chal --agent all         # parallel race across free triage, GPU, and MCP engines
./ctf plan ./chal                # profile target and generate intelligent execution plan
./ctf mcp list                   # inspect MCP ecosystem servers, health & permission tiers
./ctf mcp-server                 # run KRYPT itself as a FastMCP stdio server
./ctf triggers                   # inspect automation rules, policy, and audit log
./ctf --briefing "ciphertext"   # fileless instant crypto / text / url solve
./ctf worker                     # ACTIVE CTF WORKER: autonomous multi-tier solver loop
./ctf worker --concurrency 2 --max-retries 2 --dry-run  # resilient parallel worker with retry/dry-run
./ctf worker --ctfd <url> --token <tok> # sync challenges, solve, and auto-submit flags
./ctf queue list                 # view queued challenges and solving status
./ctf submit "flag{...}" --challenge-id 42 # direct scoreboard flag submission
./ctf ./chal --ai                # + local Ollama hypothesis
./ctf ./chal --json              # machine-readable report
./ctf --watch ~/Downloads        # WATCH: auto-hunt files the moment they land
./ctf --doctor                   # check the CTF environment is ready
```

**ACTIVE CTF WORKER — Autonomous Solving Daemon.** Runs an end-to-end autonomous competition loop:
monitors drop inboxes, connects to CTFd or rCTF scoreboards to sync unsolved challenges, executes multi-tier
solving pipelines (Tier 1: Instant Magic Decoders; Tier 2: angr, RSA, hashcat/john, forensics; Tier 3:
Autonomous MCP AI escalation), strictly validates flag candidates, auto-submits verified flags to the scoreboard,
and records writeups to the Vault:

```bash
# Start active worker in foreground with live terminal dashboard
./ctf worker --inbox ~/ctf-solver/workspace/inbox ~/Downloads --event "Incursion CTF"

# Connect to CTFd scoreboard, download attachments, and auto-submit
./ctf worker --ctfd https://ctf.example.com --token <api_token> --auto-submit

# Add challenges or briefing tasks directly to the worker queue
./ctf --queue-add ./crackme.elf --category rev --points 200
./ctf --queue-add "http://10.10.10.5/api" --category web --briefing "SQLi / Auth bypass"
```

**WATCH — auto-hunt on drop.** Point KRYPT at folders and it hunts flags in every new or
changed file the instant it appears — plaintext, a byte-level base64/hex decode, **and a
recursive multi-codec decode chain** (base64/32/58/62/85, hex, rot13/47, atbash, reverse, morse,
bacon, braille, binary, decimal, URL, gzip/zlib, single-byte & crib XOR, Caesar, Affine, Vigenère — chained, e.g.
`base64 → hex → rot13`) — no click or re-run. Aim it at your browser's download folder during
a live CTF. `--deep` runs the full pipeline per file;
`--event` auto-saves captures to the Vault. The GUI has a matching **WATCH** row with a live
capture panel.

```bash
./ctf --watch ~/Downloads ./drop --deep --event "picoCTF 2026"
```

**`--doctor`.** Prints a readiness report — per-category CLI tools, rockyou, the local model,
the frontier API key, the MCP engines (hexstrike-ai, ghidra, claude, agy), the Active CTF Worker, and Scoreboard status — with a
`PERFECT / STRONG / OK` verdict and exactly what to install or enable.

Pin the event's flag format for precise sweeps:

```bash
export CTF_FLAG_FORMAT='picoCTF\{[^}]+\}'
```

Reports land in `workspace/<name>-<timestamp>/report.{md,json}`.

## Challenge briefing

Paste the challenge prompt and hints into the briefing box, and the flag wrapper into
**FLAG FMT** (or leave it in the briefing). The backend:

- **derives the flag format** (e.g. `picoCTF{…}`) so matches become confidence-100 hits,
- **sweeps the briefing itself** for flags hidden in the prompt, ignoring format
  placeholders like `X{...}`,
- **finds `nc host port` and URLs** in the text and works them, so a file is optional,
- **primes the AI engines** with it as context.

## Engines

| Engine | What it does |
|---|---|
| **ALL · AUTO** *(default)* | Free engines gate the paid ones, then the paid ones **race in parallel**. Deterministic triage (instant) and the local GPU model (offline) run first and short-circuit on a flag — easy challenges are solved for free and never touch an API. If both miss, Claude MCP, Claude API and (under `KRYPT_AGY_YOLO`) agy are launched **concurrently** and the first real flag wins. |
| **APEX · MULTI-TIER** | Runs `god.py` across Tier 1 (in-memory/file magic BFS + format auto-inference), Tier 2 (concurrent plugin registry solvers: `symbolic_crackme`, `rsa_attacks`, `xor_solver`, `z3`, `sage`, `png_forensics`, `zip_forensics`, `web_fingerprint`, `qr`, `audio`, `pcap`, `doc`, `volatility`, `esoteric`, `sidechannel`), and Tier 3 Swarm escalation. |
| **SWARM · AGENTS** | Orchestrates specialized domain agents (Pwn, Rev, Crypto, Web, Forensics, Osint) with a shared blackboard (`SwarmBlackboard`) managing cross-domain artifact, clue, and hypothesis handoffs. |
| **TRIAGE** | Deterministic pipeline only. Instant, offline, never refuses. |
| **LOCAL · &lt;model&gt;** | Adds a local Ollama hypothesis on your GPU (`ai.py`). Picks an installed security model automatically, falls back to `qwen2.5-coder:7b`; override with `CTF_OLLAMA_MODEL`. |
| **CLAUDE · MCP** | Runs `claude -p` against the challenge with a scoped, read-only MCP allowlist (ghidra, hexstrike-ai). No skip-permissions. |
| **CLAUDE · API** | Calls the Anthropic Messages API directly on **Opus 5.5** (override with `$KRYPT_API_MODEL`) and **sees the challenge image**, for clues drawn in pixels, QR codes or handwriting — the hard-challenge brain of the race. Bring your own key via `ANTHROPIC_API_KEY` or `~/.config/krypt/config.json`; multiple keys rotate by remaining credit. |
| **AGY · MCP** | Hands you a ready-to-run `agy -p` command. It only runs unattended if you opt in with `KRYPT_AGY_YOLO=1`. |

## Vault & writeups

Name your CTF in the **EVENT** field. Every captured flag is saved to that event along with
a generated **writeup** (title, TL;DR, approach, flag, tools, takeaways). It's deterministic,
so no AI tokens are spent. Open **◆ VAULT** to browse events and solves, read writeups, and
export any writeup, or a whole event, as **Markdown** or **PDF**. Storage is plain files
under `vault/`.

## Layout

```
ctf · krypt            CLI & interactive TUI launchers
pyproject.toml         package metadata, entrypoints (`krypt`, `krypt-mcp`), pytest config
ctfsolver/
  __main__.py          CLI, orchestration, recursive hunt, plan, mcp, worker, watch, doctor, tui
  tui.py               AGX/Claude-style interactive Terminal UI (logo, welcome card, input box, shimmer)
  god.py               Apex multi-tier autonomous solver
  planner.py           Challenge profiler, capability-aware task planner, retry/fallback recovery & flag verification
  mcp_hub.py           MCP ecosystem manager, permission tiers (`read_only`/`analysis`/`active`), SDK client calls
  mcp_server.py        KRYPT FastMCP stdio server exposing triage, decoders, solvers, planner & vault
  automation.py        Declarative trigger rules, permission policy, dedup & JSONL audit logging
  detect.py            input classification
  categories.py        domain → tool/skill arsenals
  flags.py             flag sweep — plaintext + base64/hex + recursive magic decode (strict)
  scoreboard.py        CTFd / rCTF scoreboard client & automatic submission
  worker.py            Active CTF Worker daemon, crash recovery, retries, concurrency & task logs
  research.py          Dynamic tools discovery engine & catalog (repos, venv, binaries)
  specialists.py       Domain specialist agents (pwn, rev, crypto, web, forensics, osint)
  swarm.py             Multi-agent swarm coordinator & shared blackboard
  watch.py             real-time folder watcher / auto-hunt engine
  doctor.py            CTF-environment & MCP ecosystem readiness report
  decoders.py          magic BFS decoder + XOR/Caesar/Affine/Vigenère brute force
  crack.py             rockyou auto-crack (zip / steghide / hash)
  solvers/             plugin registry, symbolic/angr, z3 (AST-hardened), sage, rsa_attacks, xor_solver, png/zip forensics, web_fingerprint, jwt_web, pwn_scaffold, …
  triage/              per-category modules (binary, image, audio, archive, pcap, pdf, web, osint, …)
  agents.py            claude / agy deep-hunt runners with scoped read-only MCP allowlists
  ai.py · ai_api.py    local Ollama assist · Anthropic API engine (vision)
  vault.py · export.py events, writeups, Markdown/PDF export
gui/
  server.py            stdlib backend on 127.0.0.1:8777 (live jobs, plan, mcp, triggers, worker, vault)
  index.html           KRYPT monochrome CRT Web UI with Queue/Scoreboard, Arsenal & Vault drawers
  launch.sh            starts the backend and opens a fullscreen app window
tests/                 unit tests for decoders, solvers, registry, planner, MCP hub/server, automation, worker, GUI API, and TUI
```

## Tests

```bash
python -m pytest                  # whole suite
python tests/test_decoders.py     # or run one file directly
```

CI runs the suite on every push ([`.github/workflows/tests.yml`](.github/workflows/tests.yml)).

## License

[MIT](LICENSE) © Nithin G
