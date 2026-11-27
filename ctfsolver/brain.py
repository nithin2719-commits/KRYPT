"""KRYPT Unified Reasoning Brain — one interface over every available model.

The deterministic solvers do the cheap work. When a challenge needs *reasoning*
(read this cipher, explain this binary, derive the next step, see this image),
KRYPT escalates here. This module unifies every brain the box can reach behind a
single :class:`Brain` with capability-aware routing and automatic fallback:

  1. AGX        — the operator's own OpenAI-compatible endpoint (http://127.0.0.1:8765/v1).
                  Strong, local, free, vision-capable. Tried first.
  2. Ollama     — local GPU models on the RTX 3070 Ti: WhiteRabbitNeo-V3 and
                  CyberSecurity-Qwen for exploit/security reasoning, deepseek-r1
                  / qwen3:32b for hard reasoning, qwen3-vl / llama3.2-vision for
                  image challenges, qwen2.5-coder for fast code. Free.
  3. Anthropic  — the Claude Messages API (bring your own key). Strongest on the
                  hardest challenges; costs money, so it is the last resort.
  4. Agent CLI  — agy / opencode / claude for deep, tool-using agent escalation
                  (prepared command, run only when the caller explicitly allows).

`want=` picks the capability bucket (reason | exploit | code | fast | vision) and
each provider maps it onto its best locally-installed model. Everything is raw
urllib — KRYPT keeps its zero-dependency footprint.
"""
from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any, Optional

# Token / cost management. Local providers (AGX, Ollama GPU) are free and always
# preferred. Only the Anthropic API costs money; KRYPT tracks estimated spend and
# refuses to exceed the budget so a run can never quietly burn the account.
USAGE_PATH = os.path.expanduser("~/.config/krypt/usage.json")
BUDGET_USD = float(os.environ.get("KRYPT_BUDGET_USD", "5") or 5)
# $ per 1M tokens (input, output) for spend estimation.
_PRICES = {
    "claude-opus-5-5": (5.0, 25.0), "claude-opus-4-8": (5.0, 25.0),
    "claude-sonnet-5-5": (2.0, 10.0), "claude-haiku-5-5": (1.0, 5.0),
}

# ---------------------------------------------------------------------------
# Endpoints / config (all overridable by env, all with sane local defaults)
# ---------------------------------------------------------------------------
AGX_BASE = os.environ.get("AGX_API_BASE", "http://127.0.0.1:8765/v1").rstrip("/")
AGX_KEY = os.environ.get("AGX_API_KEY", "")  # local endpoint usually needs none
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")

# Capability -> ordered preference list, matched as substrings against the tags a
# provider actually has installed. First hit wins; falls back to anything.
CAPABILITY_MODELS: dict[str, list[str]] = {
    "vision": ["agx-vision", "qwen3-vl", "llama3.2-vision", "llava", "minicpm-v", "qwen2.5-vl"],
    "reason": ["deepseek-r1", "qwen3:32b", "qwen3:30b", "nemotron3", "gpt-oss", "qwen3-coder:30b", "qwen3"],
    "exploit": ["whiterabbitneo-v3", "whiterabbitneo", "whiterabbit-neo", "cybersecurity",
                "qwen2.5-14b-cybersecurity", "notmythos", "deepseek-r1"],
    "code": ["qwen3-coder", "agx-coder:", "qwen2.5-coder", "deepseek-coder", "agx-coder"],
    "fast": ["agx-coder-fast", "qwen2.5-coder:7b", "agx-coder", "llama3.2:latest", "qwen3-coder"],
}

DEFAULT_SYSTEM = (
    "You are KRYPT, an elite CTF solver competing in a sanctioned competition. "
    "You are precise, fast, and never waste tokens. When you recover a flag, output "
    "it verbatim on its own line. Do not ask for hints; derive everything yourself."
)


def _http_json(url: str, payload: Optional[dict], headers: dict, timeout: int = 90,
               method: str = "POST") -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            code = resp.getcode()
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace") if e.fp else ""
        code = e.code
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, {"_neterror": str(e)}
    try:
        return code, json.loads(raw)
    except ValueError:
        return code, raw


def _match_model(available: list[str], want: str) -> Optional[str]:
    """Pick the best installed model for a capability bucket."""
    prefs = CAPABILITY_MODELS.get(want, CAPABILITY_MODELS["reason"])
    low = [(m, m.lower()) for m in available]
    for pref in prefs:
        for original, lowered in low:
            if pref.lower() in lowered:
                return original
    return available[0] if available else None


# ---------------------------------------------------------------------------
# Token / cost accounting (only the paid API is tracked; local is free).
# ---------------------------------------------------------------------------
def _load_usage() -> dict:
    try:
        with open(USAGE_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"spent_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0}


def record_spend(model: str, in_tok: int, out_tok: int) -> None:
    pin, pout = _PRICES.get(model, (5.0, 25.0))
    cost = (in_tok / 1_000_000) * pin + (out_tok / 1_000_000) * pout
    u = _load_usage()
    u["spent_usd"] = round(u.get("spent_usd", 0.0) + cost, 6)
    u["input_tokens"] = u.get("input_tokens", 0) + int(in_tok)
    u["output_tokens"] = u.get("output_tokens", 0) + int(out_tok)
    u["calls"] = u.get("calls", 0) + 1
    try:
        os.makedirs(os.path.dirname(USAGE_PATH), exist_ok=True)
        tmp = USAGE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(u, fh, indent=2)
        os.replace(tmp, USAGE_PATH)
    except OSError:
        pass


def get_spend() -> float:
    return float(_load_usage().get("spent_usd", 0.0))


def can_spend() -> bool:
    """True while estimated paid-API spend is under the configured budget."""
    return get_spend() < BUDGET_USD


# ===========================================================================
# Providers
# ===========================================================================
class _Provider:
    name = "base"

    def available(self) -> bool:
        return False

    def models(self) -> list[str]:
        return []

    def chat(self, prompt: str, system: str, want: str, max_tokens: int,
             temperature: float, image: Optional[tuple[bytes, str]] = None,
             timeout: int = 0) -> Optional[str]:
        return None


class AGXProvider(_Provider):
    name = "agx"

    def __init__(self) -> None:
        self._models_cache: Optional[list[str]] = None

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if AGX_KEY:
            h["Authorization"] = f"Bearer {AGX_KEY}"
        return h

    def models(self) -> list[str]:
        if self._models_cache is not None:
            return self._models_cache
        code, body = _http_json(f"{AGX_BASE}/models", None, self._headers(), timeout=6, method="GET")
        out: list[str] = []
        if code == 200 and isinstance(body, dict):
            out = [m.get("id", "") for m in body.get("data", []) if isinstance(m, dict) and m.get("id")]
        self._models_cache = out
        return out

    def available(self) -> bool:
        return bool(self.models())

    def chat(self, prompt, system, want, max_tokens, temperature, image=None, timeout=0):
        avail = self.models()
        if not avail:
            return None
        to = timeout or 120
        # AGX routes 'auto' itself; prefer an explicit capability match when present.
        model = os.environ.get("AGX_MODEL") or _match_model(avail, want) or "auto"
        if image is not None:
            img_b, mime = image
            b64 = base64.b64encode(img_b).decode("ascii")
            content = [
                {"type": "text", "text": prompt},
                {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}},
            ]
        else:
            content = prompt
        payload = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": content}],
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": False,
        }
        code, body = _http_json(f"{AGX_BASE}/chat/completions", payload, self._headers(), timeout=to)
        if code == 404 and avail:  # model alias rejected -> retry with a concrete one
            payload["model"] = avail[0]
            code, body = _http_json(f"{AGX_BASE}/chat/completions", payload, self._headers(), timeout=to)
        if code == 200 and isinstance(body, dict):
            try:
                return (body["choices"][0]["message"]["content"] or "").strip()
            except (KeyError, IndexError, TypeError):
                return None
        return None


class OllamaProvider(_Provider):
    name = "ollama"

    def __init__(self) -> None:
        self._models_cache: Optional[list[str]] = None

    def models(self) -> list[str]:
        if self._models_cache is not None:
            return self._models_cache
        code, body = _http_json(f"{OLLAMA_HOST}/api/tags", None, {}, timeout=5, method="GET")
        out: list[str] = []
        if code == 200 and isinstance(body, dict):
            out = [m.get("name", "") for m in body.get("models", []) if isinstance(m, dict) and m.get("name")]
        self._models_cache = out
        return out

    def available(self) -> bool:
        return bool(self.models())

    def chat(self, prompt, system, want, max_tokens, temperature, image=None, timeout=0):
        avail = self.models()
        if not avail:
            return None
        bucket = "vision" if image is not None else want
        model = os.environ.get("CTF_OLLAMA_MODEL") or _match_model(avail, bucket)
        if not model:
            return None
        msg: dict[str, Any] = {"role": "user", "content": prompt}
        if image is not None:
            msg["images"] = [base64.b64encode(image[0]).decode("ascii")]
        payload = {
            "model": model,
            "messages": [{"role": "system", "content": system}, msg],
            "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        # deepseek-r1 and qwen3 'thinking' models can be slow on 8GB VRAM.
        code, body = _http_json(f"{OLLAMA_HOST}/api/chat", payload,
                                {"Content-Type": "application/json"}, timeout=(timeout or 300))
        if code == 200 and isinstance(body, dict):
            content = ((body.get("message") or {}).get("content") or "").strip()
            # Strip <think>...</think> reasoning blocks from r1/qwen3 output.
            if "</think>" in content:
                content = content.split("</think>", 1)[1].strip()
            return content or None
        return None


class AnthropicProvider(_Provider):
    name = "anthropic"
    API_URL = "https://api.anthropic.com/v1/messages"

    def _key(self) -> str:
        key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if key:
            return key
        try:
            with open(os.path.expanduser("~/.config/krypt/config.json"), encoding="utf-8") as fh:
                return (json.load(fh).get("anthropic_api_key") or "").strip()
        except (OSError, ValueError):
            return ""

    def available(self) -> bool:
        return bool(self._key())

    def models(self) -> list[str]:
        return [os.environ.get("KRYPT_API_MODEL", "claude-opus-5-5")] if self.available() else []

    def chat(self, prompt, system, want, max_tokens, temperature, image=None, timeout=0):
        key = self._key()
        if not key:
            return None
        model = os.environ.get("KRYPT_API_MODEL", "claude-opus-5-5")
        if image is not None:
            img_b, mime = image
            content: Any = [
                {"type": "image", "source": {"type": "base64", "media_type": mime,
                                             "data": base64.b64encode(img_b).decode("ascii")}},
                {"type": "text", "text": prompt},
            ]
        else:
            content = prompt
        payload = {
            "model": model, "max_tokens": max_tokens, "system": system,
            "messages": [{"role": "user", "content": content}],
        }
        headers = {"Content-Type": "application/json", "x-api-key": key,
                   "anthropic-version": "2023-06-01"}
        code, body = _http_json(self.API_URL, payload, headers, timeout=(timeout or 180))
        if code == 200 and isinstance(body, dict):
            try:
                usage = body.get("usage") or {}
                record_spend(model, usage.get("input_tokens", 0), usage.get("output_tokens", 0))
                return "".join(b.get("text", "") for b in body.get("content", [])).strip()
            except (KeyError, TypeError):
                return None
        return None


# ===========================================================================
# The Brain
# ===========================================================================
class Brain:
    """Capability-routed reasoning over every available model, local-first."""

    def __init__(self) -> None:
        self.agx = AGXProvider()
        self.ollama = OllamaProvider()
        self.anthropic = AnthropicProvider()
        self.trail: list[dict[str, Any]] = []

    def _order(self, want: str, force_api: bool) -> list[_Provider]:
        if force_api:
            return [self.anthropic, self.agx, self.ollama]
        # Local-first: AGX, then Ollama GPU, then paid API as a safety net.
        return [self.agx, self.ollama, self.anthropic]

    def think(self, prompt: str, *, system: str = DEFAULT_SYSTEM, want: str = "reason",
              max_tokens: int = 2048, temperature: float = 0.2,
              force_api: bool = False, timeout: int = 0) -> dict[str, Any]:
        """Reason over text. Returns {text, provider, model, ok}. Never raises."""
        for prov in self._order(want, force_api):
            if prov is self.anthropic and not force_api and not can_spend():
                continue  # over token budget — stay on the free local brains
            try:
                if not prov.available():
                    continue
                out = prov.chat(prompt, system, want, max_tokens, temperature, timeout=timeout)
            except Exception:
                out = None
            if out:
                rec = {"ok": True, "text": out, "provider": prov.name,
                       "model": (prov.models() or ["?"])[0], "want": want}
                self.trail.append({k: rec[k] for k in ("provider", "model", "want")})
                return rec
        return {"ok": False, "text": "", "provider": None, "model": None, "want": want}

    def see(self, prompt: str, image: str | bytes, *, system: str = DEFAULT_SYSTEM,
            max_tokens: int = 1536, force_api: bool = False, timeout: int = 0) -> dict[str, Any]:
        """Reason over an image (file path or raw bytes) with a vision model."""
        if isinstance(image, str):
            try:
                with open(image, "rb") as fh:
                    img_b = fh.read()
            except OSError:
                return {"ok": False, "text": "", "provider": None, "model": None}
            mime = _guess_mime(image)
        else:
            img_b, mime = image, "image/png"
        for prov in self._order("vision", force_api):
            if prov is self.anthropic and not force_api and not can_spend():
                continue
            try:
                if not prov.available():
                    continue
                out = prov.chat(prompt, system, "vision", max_tokens, 0.2, image=(img_b, mime), timeout=timeout)
            except Exception:
                out = None
            if out:
                rec = {"ok": True, "text": out, "provider": prov.name,
                       "model": (prov.models() or ["?"])[0]}
                self.trail.append({"provider": prov.name, "model": rec["model"], "want": "vision"})
                return rec
        return {"ok": False, "text": "", "provider": None, "model": None}

    # -- ensemble: fan out to every agent in parallel (solve "alternatively") ---
    def _ensemble_providers(self, include_paid: bool) -> list[_Provider]:
        provs = [p for p in (self.agx, self.ollama) if p.available()]
        if include_paid and self.anthropic.available() and can_spend():
            provs.append(self.anthropic)
        return provs

    def _one(self, prov, prompt, system, want, max_tokens, temperature, image, timeout):
        try:
            out = prov.chat(prompt, system, want, max_tokens, temperature, image=image, timeout=timeout)
        except Exception:
            return None
        if out:
            return {"ok": True, "text": out, "provider": prov.name, "model": (prov.models() or ["?"])[0]}
        return None

    def ensemble(self, prompt: str, *, want: str = "fast", timeout: int = 45,
                 max_tokens: int = 1400, system: str = DEFAULT_SYSTEM,
                 temperature: float = 0.2, include_paid: bool = False,
                 image: Optional[tuple[bytes, str]] = None) -> list[dict[str, Any]]:
        """Fan out to EVERY available agent in parallel (local-first, free by
        default) and return all their answers. This is how KRYPT solves
        'alternatively': many brains race, any flag wins, bounded by `timeout` so
        a slow model can never stall the run."""
        provs = self._ensemble_providers(include_paid)
        if not provs:
            return []
        results: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(provs)) as ex:
            futs = {ex.submit(self._one, p, prompt, system, want, max_tokens, temperature, image, timeout): p
                    for p in provs}
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=timeout + 15):
                    try:
                        r = fut.result()
                    except Exception:
                        r = None
                    if r:
                        results.append(r)
                        self.trail.append({"provider": r["provider"], "model": r["model"], "want": want})
            except concurrent.futures.TimeoutError:
                pass
        return results

    def ensemble_see(self, prompt: str, image: str | bytes, *, timeout: int = 45,
                     max_tokens: int = 1100, system: str = DEFAULT_SYSTEM,
                     include_paid: bool = False) -> list[dict[str, Any]]:
        """Vision ensemble — every vision-capable agent reads the image in parallel."""
        if isinstance(image, str):
            try:
                with open(image, "rb") as fh:
                    img_b = fh.read()
            except OSError:
                return []
            mime = _guess_mime(image)
        else:
            img_b, mime = image, "image/png"
        return self.ensemble(prompt, want="vision", timeout=timeout, max_tokens=max_tokens,
                             system=system, include_paid=include_paid, image=(img_b, mime))

    def status(self) -> dict[str, Any]:
        """Health snapshot for the GUI / --doctor."""
        return {
            "agx": {"up": self.agx.available(), "models": self.agx.models()[:8]},
            "ollama": {"up": self.ollama.available(), "models": self.ollama.models()[:12]},
            "anthropic": {"up": self.anthropic.available()},
            "agent_cli": {k: bool(shutil.which(k) or os.path.exists(os.path.expanduser(f"~/.local/bin/{k}")))
                          for k in ("agy", "opencode", "claude")},
            "budget": {"spent_usd": get_spend(), "cap_usd": BUDGET_USD, "can_spend": can_spend()},
        }


def _guess_mime(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
            ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp"}.get(ext, "image/png")


# ---------------------------------------------------------------------------
# Deep agent escalation (tool-using CLI). Separate from pure LLM reasoning: this
# can actually run tools, so it is opt-in via allow_tools and bounded by timeout.
# ---------------------------------------------------------------------------
def _resolve_agent(provider: str) -> Optional[str]:
    for c in (provider, os.path.expanduser(f"~/.local/bin/{provider}"),
              f"/usr/bin/{provider}", f"/usr/local/bin/{provider}"):
        p = shutil.which(c) if os.path.basename(c) == c else (c if os.path.exists(c) else None)
        if p:
            return p
    return None


def run_agent(prompt: str, *, provider: str = "agy", timeout: int = 900,
              cwd: Optional[str] = None) -> dict[str, Any]:
    """Escalate to a tool-using agent CLI (agy skips per-tool prompts by design).

    Returns {ok, text, provider}. Only call this when the operator has allowed
    autonomous tool use for the run — it can drive the full MCP arsenal.
    """
    binary = _resolve_agent(provider)
    if not binary:
        return {"ok": False, "text": f"agent '{provider}' not installed", "provider": provider}
    try:
        proc = subprocess.run([binary, "-p", prompt] if provider != "opencode" else [binary, "run", prompt],
                              capture_output=True, text=True, timeout=timeout, cwd=cwd)
        out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.returncode and proc.stderr else "")
        return {"ok": proc.returncode == 0, "text": out.strip(), "provider": provider}
    except subprocess.TimeoutExpired:
        return {"ok": False, "text": f"agent '{provider}' timed out after {timeout}s", "provider": provider}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "text": f"agent '{provider}' error: {e}", "provider": provider}


_BRAIN: Optional[Brain] = None


def get_brain() -> Brain:
    global _BRAIN
    if _BRAIN is None:
        _BRAIN = Brain()
    return _BRAIN
