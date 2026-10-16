"""The Router owns the conversation and fails over between brains.

Because every provider is a stateless `messages -> text` function and the Router
holds the one true transcript, switching brains mid-conversation loses nothing:
the next brain sees the identical history. That is the whole "Claude's 5-hour
session died, keep going on NVIDIA with the same context" guarantee.

Policy on failure, by error kind:
  auth   -> disable the brain for the whole session
  limit  -> cooldown 1 hour (Claude's cap resets; try again later)
  rate_limit -> cooldown 45 s
  transient  -> cooldown 15 s
  bad    -> cooldown 10 s
On every kind the Router immediately advances to the next available brain, so a
single chat turn transparently walks down the stack until one answers.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from .config import Provider, load_providers
from .providers import REFRAME, ProviderError, call_provider, is_refusal

_COOLDOWN = {"auth": 10 ** 9, "limit": 3600, "rate_limit": 45, "transient": 15,
             "bad": 10, "filtered": 900}


def _reframed(messages: list[dict]) -> list[dict]:
    """Append an authorization nudge to the last user turn for a one-shot retry."""
    msgs = [dict(m) for m in messages]
    for m in reversed(msgs):
        if m.get("role") == "user" and isinstance(m.get("content"), str):
            m["content"] = m["content"] + "\n\n" + REFRAME
            return msgs
    msgs.append({"role": "user", "content": REFRAME})
    return msgs

# Router event callback: (event, provider_name, detail)
#   "try"   -> about to call this brain
#   "ok"    -> this brain answered
#   "fail"  -> this brain failed (detail = kind: reason)
#   "exhausted" -> no brain could answer
Notify = Optional[Callable[[str, str, str], None]]


@dataclass
class _State:
    cooldown_until: float = 0.0
    disabled: bool = False
    fails: int = 0
    calls: int = 0


@dataclass
class Router:
    providers: list[Provider] = field(default_factory=list)
    state: dict = field(default_factory=dict)
    pinned: Optional[str] = None  # force a single brain (TUI /model <name>)
    filtering: bool = False       # a cloud brain has refused this session → float
                                  # local/uncensored brains up so we stop hitting it

    def __post_init__(self):
        if not self.providers:
            self.providers = load_providers()
        for p in self.providers:
            self.state.setdefault(p.name, _State())

    # -- introspection -----------------------------------------------------
    def roster(self) -> list[tuple[Provider, str]]:
        """(provider, status) for the TUI: ready / off / cooldown Ns / no-key."""
        now = time.time()
        rows = []
        for p in self.providers:
            st = self.state[p.name]
            if not p.available():
                status = "no-key" if p.kind in ("openai", "anthropic") else "off"
            elif st.disabled:
                status = "disabled"
            elif st.cooldown_until > now:
                status = f"cooldown {int(st.cooldown_until - now)}s"
            else:
                status = "ready"
            rows.append((p, status))
        return rows

    def _candidates(self, solving: bool = False, prefer: str = None) -> list[Provider]:
        now = time.time()
        if self.pinned:
            return [p for p in self.providers if p.name == self.pinned]

        def live(p):
            st = self.state[p.name]
            return p.available() and not st.disabled and st.cooldown_until <= now

        if not solving:
            out = [p for p in self.providers if live(p)]
        else:
            # solve loop: completion brains first (fast, no nested agent), then
            # planner-capable agentic brains (agy) as strong fallback. Agentic
            # brains that aren't planner-safe (claude-cli) are left out so they
            # don't get auto-denied headless.
            comp = [p for p in self.providers if live(p) and not p.agentic]
            plan = [p for p in self.providers if live(p) and p.agentic and p.planner_ok]
            out = comp + plan
        # A brain that refused is already benched by its own `filtered` cooldown, so
        # it drops out of live() — but EVERY other brain stays in rotation. NVIDIA,
        # Groq, OpenRouter, GLM and the rest each get their turn (one squeamish model
        # says nothing about the next), and the solve order already keeps the local
        # uncensored brains in the pool as the no-filter floor if the cloud all balks.
        # So no special reorder is needed here; `self.filtering` is just a session flag.
        # a domain preference (e.g. rev/pwn → agy-hydrogen) moves to the front
        if prefer:
            out.sort(key=lambda p: 0 if p.name == prefer else 1)
        return out

    def _penalize(self, p: Provider, kind: str):
        st = self.state[p.name]
        st.fails += 1
        if kind == "auth":
            st.disabled = True
        else:
            st.cooldown_until = time.time() + _COOLDOWN.get(kind, 15)

    # -- the one call everything goes through ------------------------------
    def chat(self, messages: list[dict], on_token=None, notify: Notify = None,
             max_tokens: int = 2048, temperature: float = 0.3,
             timeout: int = 180, solving: bool = False,
             prefer: str = None) -> tuple[str, str]:
        """Return (text, provider_name). Walks the stack until a brain answers.

        solving=True orders brains for the solve loop: completion brains first,
        planner-capable agy as strong fallback. `prefer` floats one brain to the
        front (domain routing), without disabling failover to the rest.
        """
        cands = self._candidates(solving, prefer)
        if not cands:
            if notify:
                notify("exhausted", "", "every brain is on cooldown or unconfigured")
            raise RuntimeError("No brain available. Add a key to ~/.config/krypt/keys.env "
                               "or start Ollama (`ollama serve`).")
        last_err = ""
        started = False
        for p in cands:
            self.state[p.name].calls += 1
            if notify:
                notify("try", p.name, p.label)
            # Stream live. Auth/429/connection failures happen before the first
            # token, so a failed brain prints nothing; a (rare) mid-stream failure
            # is announced via notify and the next brain answers fresh.
            try:
                text = call_provider(p, messages, on_token=on_token,
                                     max_tokens=max_tokens, temperature=temperature,
                                     timeout=timeout)
                if is_refusal(text):
                    # safety filter, not a real answer. One reframe retry with the
                    # (true) authorization context — clears most soft refusals.
                    retry = ""
                    try:
                        retry = call_provider(p, _reframed(messages), on_token=None,
                                              max_tokens=max_tokens,
                                              temperature=min(0.7, temperature + 0.2),
                                              timeout=timeout)
                    except Exception:
                        retry = ""
                    if retry and not is_refusal(retry):
                        if notify:
                            notify("ok", p.name, p.label)
                        return retry, p.name
                    # still blocked: treat the brain as down for this challenge and
                    # fail over. KRYPT does not stop because a model got squeamish.
                    self.filtering = True
                    self._penalize(p, "filtered")
                    if notify:
                        notify("filtered", p.name, "safety filter — failing over")
                    continue
                if notify:
                    notify("ok", p.name, p.label)
                return text, p.name
            except ProviderError as e:
                last_err = f"{e.kind}: {e.msg}"
                self._penalize(p, e.kind)
                if notify:
                    notify("fail", p.name, last_err)
                continue
            except Exception as e:  # defensive: never let one brain kill the turn
                last_err = f"transient: {e}"
                self._penalize(p, "transient")
                if notify:
                    notify("fail", p.name, last_err)
                continue
        if notify:
            notify("exhausted", "", last_err)
        raise RuntimeError(f"All brains failed. Last error: {last_err}")

    def pin(self, name: Optional[str]) -> bool:
        if name is None:
            self.pinned = None
            return True
        if any(p.name == name for p in self.providers):
            self.pinned = name
            # a manual pick clears its cooldown so the user isn't blocked
            self.state[name].cooldown_until = 0.0
            self.state[name].disabled = False
            return True
        return False
