"""Provider configuration for KRYPT's multi-brain router.

Every cloud brain here speaks the OpenAI /chat/completions format, so one code
path drives all of them and failover between them is lossless. Keys are read
from the environment and from ~/.config/krypt/keys.env (simple KEY=VALUE lines).
Priority / model overrides live in ~/.config/krypt/providers.json (optional).

Nothing here needs a key to *exist*: providers with no key (or, for the CLI,
no binary) are simply skipped. Local Ollama always works, so KRYPT is never
fully offline — exactly the "when Claude's 5-hour session dies, keep going"
guarantee.
"""
from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

CONFIG_DIR = Path(os.path.expanduser("~/.config/krypt"))
KEYS_ENV = CONFIG_DIR / "keys.env"
PROVIDERS_JSON = CONFIG_DIR / "providers.json"


def _load_keys_env() -> dict[str, str]:
    """Read ~/.config/krypt/keys.env into a dict (does not touch os.environ)."""
    out: dict[str, str] = {}
    try:
        for line in KEYS_ENV.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return out


_FILE_KEYS = _load_keys_env()


def getkey(*names: str) -> Optional[str]:
    """First non-empty value for any of these names, env first then keys.env."""
    for n in names:
        v = os.environ.get(n)
        if v:
            return v.strip()
    for n in names:
        v = _FILE_KEYS.get(n)
        if v:
            return v
    return None


@dataclass
class Provider:
    name: str                 # short id, e.g. "nvidia"
    label: str                # human label for the TUI
    kind: str                 # "openai" | "anthropic" | "claude_cli" | "ollama"
    model: str                # default model id
    base_url: str = ""        # OpenAI-compatible base (…/v1)
    key: Optional[str] = None # resolved api key (None if not needed/absent)
    key_env: tuple[str, ...] = ()  # env/keys.env names that supply the key
    vision: bool = False      # can accept image content blocks
    enabled: bool = True
    note: str = ""            # setup hint shown when unavailable
    extra_headers: dict = field(default_factory=dict)
    agentic: bool = False     # True = a CLI agent that runs its own tools; it
                              # can't serve as a completion brain inside KRYPT's
                              # tool loop (it tries to act and gets auto-denied).
    planner_ok: bool = False  # agentic brain that, told "don't execute", reliably
                              # emits one command as text — usable as a loop planner.
    keyless: bool = False     # OpenAI-compatible endpoint that needs no api key.
    uncensored: bool = False  # local security/pentest model with no content filter —
                              # the preferred backstop once a cloud brain has refused.

    def __post_init__(self):
        if self.kind in ("claude_cli", "agy_cli", "opencode_cli"):
            self.agentic = True
        if self.kind in ("agy_cli", "opencode_cli"):
            self.planner_ok = True   # verified: both respect "do not execute"

    def available(self) -> bool:
        if not self.enabled:
            return False
        if self.kind in ("claude_cli", "agy_cli", "opencode_cli"):
            bin0 = (self.base_url or self.kind.split("_")[0]).split()[0]
            return shutil.which(bin0) is not None or Path(bin0).exists()
        if self.kind == "ollama":
            return True  # reachability is checked lazily at call time
        if self.kind in ("openai", "anthropic"):
            return bool(self.base_url or self.kind == "anthropic") and (bool(self.key) or self.keyless)
        return False


def _default_providers() -> list[Provider]:
    """The stock brain stack, in default failover priority order.

    Claude first (strongest), then the free cloud brains that keep KRYPT alive
    when Claude's session is spent, then always-on local models.
    """
    P: list[Provider] = []

    # 1. Claude via the installed CLI — uses the user's Claude login, no api key.
    P.append(Provider(
        "claude-cli", "Claude (CLI session)", "claude_cli",
        model="", base_url="claude",
        vision=False,
        note="install the `claude` CLI and sign in",
    ))

    # 2. agy "Gemini 4 Hydrogen" — Nithin's strong brain, no api key, takes over
    #    the moment Claude's 5-hour session is spent.
    P.append(Provider(
        "agy-hydrogen", "Gemini 4 Hydrogen (agy)", "agy_cli",
        model="Gemini 4 Hydrogen (High)", base_url="agy", vision=False,
        note="needs the `agy` CLI signed in",
    ))

    # opencode free models — DeepSeek-v4.1 / Nemotron via opencode's gateway,
    # NO api key, NO rental. Strong free brains that work out of the box.
    _oc = shutil.which("opencode") or os.path.expanduser("~/.opencode/bin/opencode")
    P.append(Provider(
        "opencode-deepseek", "DeepSeek v4.1 (opencode free)", "opencode_cli",
        model="opencode/deepseek-v4.1-flash-free", base_url=_oc, vision=False,
        note="opencode CLI — free, no key",
    ))
    P.append(Provider(
        "opencode-fast", "Nemotron Lightning (opencode free)", "opencode_cli",
        model="opencode/nemotron-3.5-lightning-free", base_url=_oc, vision=False,
        note="opencode CLI — free, no key",
    ))
    P.append(Provider(
        "opencode-vision", "Nemotron Vision (opencode free)", "opencode_cli",
        model="opencode/nemotron-3.5-super-vl-free", base_url=_oc, vision=True,
        note="opencode CLI — free, no key, sees images",
    ))
    # Pollinations — fully keyless OpenAI-compatible endpoint (GPT-6 Luna). No key.
    P.append(Provider(
        "pollinations", "Pollinations (free, keyless)", "openai",
        model="openai", base_url="https://text.pollinations.ai/openai",
        keyless=True, vision=False, note="keyless public endpoint",
    ))

    # 3. Claude via API key (independent of the CLI session).
    P.append(Provider(
        "anthropic", "Claude (API)", "anthropic",
        model="claude-opus-4-8", key=getkey("ANTHROPIC_API_KEY"),
        key_env=("ANTHROPIC_API_KEY",), vision=True,
        note="put ANTHROPIC_API_KEY in ~/.config/krypt/keys.env",
    ))

    # 3. NVIDIA NIM — free, strong (DeepSeek/Qwen/Nemotron), the main fallback.
    P.append(Provider(
        "nvidia", "NVIDIA NIM (free)", "openai",
        model="nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        base_url="https://integrate.api.nvidia.com/v1",
        key=getkey("NVIDIA_API_KEY", "NVIDIA_NIM_API_KEY"),
        key_env=("NVIDIA_API_KEY",), vision=False,
        note="free key (nvapi-…) from build.nvidia.com -> keys.env NVIDIA_API_KEY",
    ))

    # 4. Groq — free, fastest.
    P.append(Provider(
        "groq", "Groq (free, fast)", "openai",
        model="qwen/qwen3.8-27b",
        base_url="https://api.groq.com/openai/v1",
        key=getkey("GROQ_API_KEY"), key_env=("GROQ_API_KEY",), vision=False,
        note="free key from console.groq.com -> keys.env GROQ_API_KEY",
    ))

    # 5. Cerebras — free, very fast.
    P.append(Provider(
        "cerebras", "Cerebras (free, fast)", "openai",
        model="gpt-oss-120b",
        base_url="https://api.cerebras.ai/v1",
        key=getkey("CEREBRAS_API_KEY"), key_env=("CEREBRAS_API_KEY",), vision=False,
        note="free key from cloud.cerebras.ai -> keys.env CEREBRAS_API_KEY",
    ))

    # 6. Gemini — free, huge context (good for big forensics blobs). Vision too.
    P.append(Provider(
        "gemini", "Gemini (free, big ctx)", "openai",
        model="gemini-2.5-flash",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        key=getkey("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        key_env=("GEMINI_API_KEY",), vision=True,
        note="free key from aistudio.google.com -> keys.env GEMINI_API_KEY",
    ))

    # 7. DeepSeek direct — very cheap reasoning.
    P.append(Provider(
        "deepseek", "DeepSeek", "openai",
        model="deepseek-reasoner",
        base_url="https://api.deepseek.com",
        key=getkey("DEEPSEEK_API_KEY"), key_env=("DEEPSEEK_API_KEY",), vision=False,
        note="key from platform.deepseek.com -> keys.env DEEPSEEK_API_KEY",
    ))

    # GLM / Zhipu — glm-4-flash is free.
    P.append(Provider(
        "glm", "GLM-4-Flash (Zhipu)", "openai",
        model="glm-4.5-flash",
        base_url="https://open.bigmodel.cn/api/paas/v4",
        key=getkey("GLM_API_KEY", "ZHIPU_API_KEY"), key_env=("GLM_API_KEY",), vision=False,
        note="key from bigmodel.cn -> keys.env GLM_API_KEY",
    ))

    # Kimi / Moonshot.
    P.append(Provider(
        "kimi", "Kimi (Moonshot)", "openai",
        model="moonshot-v1-8k",
        base_url="https://api.moonshot.ai/v1",
        key=getkey("MOONSHOT_API_KEY", "KIMI_API_KEY"), key_env=("MOONSHOT_API_KEY",), vision=False,
        note="key from platform.moonshot.ai -> keys.env MOONSHOT_API_KEY",
    ))

    # 8. OpenRouter — FREE MODELS ONLY (pinned to :free so it never spends credit).
    P.append(Provider(
        "openrouter", "OpenRouter (free only)", "openai",
        model="nvidia/nemotron-3.5-super-vl:free",
        base_url="https://openrouter.ai/api/v1",
        key=getkey("OPENROUTER_API_KEY"), key_env=("OPENROUTER_API_KEY",), vision=False,
        note="FREE models only — never spends credit",
        extra_headers={"HTTP-Referer": "https://localhost/krypt", "X-Title": "KRYPT"},
    ))

    # agy "Gemini 3.8 Flash" — fast brain, no api key.
    P.append(Provider(
        "agy-flash", "Gemini 3.8 Flash (agy)", "agy_cli",
        model="Gemini 3.8 Flash (Low)", base_url="agy", vision=False,
        note="needs the `agy` CLI signed in",
    ))

    # AGX local gateway (Nithin's box) if a token is set.
    P.append(Provider(
        "agx", "AGX gateway", "openai",
        model="agx-coder",
        base_url="http://127.0.0.1:8765/v1",
        key=getkey("AGX_TOKEN", "AGX_API_KEY"), key_env=("AGX_TOKEN",), vision=False,
        note="set AGX_TOKEN in keys.env to use the local AGX gateway",
    ))

    # 10-13. Local Ollama models — always-on, no key. KRYPT is never dead, and a
    # LOCAL model has no cloud safety filter: when Gemini/Claude refuse an
    # (authorized) CTF step, the router fails over here and the work just happens.
    P.append(Provider(
        "ollama-coder", "Ollama qwen2.5-coder:7b", "ollama",
        model="qwen2.5-coder:7b",
        base_url="http://127.0.0.1:11434/v1", vision=False,
    ))
    # security-tuned, uncensored, GPU-fitting (~4 GB): the filter-proof backstop
    # for authorized CTF/pentest work — it does the task instead of moralizing.
    P.append(Provider(
        "ollama-wrn", "Ollama WhiteRabbitNeo (uncensored security)", "ollama",
        model="monotykamary/whiterabbitneo-v1.5a:latest",
        base_url="http://127.0.0.1:11434/v1", vision=False, uncensored=True,
    ))
    P.append(Provider(
        "ollama-cyber", "Ollama Qwen-CyberSecurity", "ollama",
        model="qingmian/Qwen2.5-14B-CyberSecurity:latest",
        base_url="http://127.0.0.1:11434/v1", vision=False, uncensored=True,
    ))
    P.append(Provider(
        "ollama-vision", "Ollama vision", "ollama",
        model="agx-vision:latest",
        base_url="http://127.0.0.1:11434/v1", vision=True,
    ))
    return P


def _apply_overrides(providers: list[Provider]) -> list[Provider]:
    """Apply ~/.config/krypt/providers.json: {"order":[...], "providers":{name:{...}}}."""
    try:
        data = json.loads(PROVIDERS_JSON.read_text())
    except Exception:
        return providers
    by_name = {p.name: p for p in providers}
    for name, patch in (data.get("providers") or {}).items():
        p = by_name.get(name)
        if not p:
            continue
        for fld in ("model", "base_url", "label", "enabled", "vision"):
            if fld in patch:
                setattr(p, fld, patch[fld])
        if "key_env" in patch:
            p.key = getkey(*patch["key_env"]) or p.key
    order = data.get("order")
    if order:
        ranked = [by_name[n] for n in order if n in by_name]
        ranked += [p for p in providers if p.name not in order]
        return ranked
    return providers


def load_providers() -> list[Provider]:
    return _apply_overrides(_default_providers())


def ensure_config_scaffold() -> None:
    """Create ~/.config/krypt and a commented keys.env template on first run."""
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        if not KEYS_ENV.exists():
            KEYS_ENV.write_text(
                "# KRYPT brain keys — paste the free ones to add fallback muscle.\n"
                "# All optional; local Ollama runs with none of them.\n"
                "#\n"
                "# NVIDIA NIM (free, strong — build.nvidia.com, no card):\n"
                "# NVIDIA_API_KEY=nvapi-...\n"
                "# Groq (free, fastest — console.groq.com):\n"
                "# GROQ_API_KEY=gsk_...\n"
                "# Cerebras (free, fast — cloud.cerebras.ai):\n"
                "# CEREBRAS_API_KEY=csk-...\n"
                "# Gemini (free, huge context — aistudio.google.com):\n"
                "# GEMINI_API_KEY=...\n"
                "# DeepSeek (cheap reasoning — platform.deepseek.com):\n"
                "# DEEPSEEK_API_KEY=sk-...\n"
                "# OpenRouter (aggregator — openrouter.ai/keys):\n"
                "# OPENROUTER_API_KEY=sk-or-...\n"
                "# Anthropic (Claude API, independent of the CLI session):\n"
                "# ANTHROPIC_API_KEY=sk-ant-...\n"
                "# AGX local gateway token:\n"
                "# AGX_TOKEN=...\n"
                "#\n"
                "# CTF campaign (krypt campaign <url>) — CTFd URL + API token (Settings→Access Tokens):\n"
                "# CTFD_URL=https://play.example-ctf.com\n"
                "# CTFD_TOKEN=ctfd_...\n"
                "# or a browser session cookie instead of a token:\n"
                "# CTF_COOKIE=session=...\n"
            )
            try:
                KEYS_ENV.chmod(0o600)
            except Exception:
                pass
    except Exception:
        pass
