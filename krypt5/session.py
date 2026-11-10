"""Conversation state + file/image attachments.

The Conversation is the single source of truth the Router replays to whichever
brain is alive. Attachments you add with `/add` or `/img` ride along with your
next message as OpenAI-format content blocks (text for files, base64 image_url
for pictures), so a vision-capable brain can see them.
"""
from __future__ import annotations

import base64
import mimetypes
from dataclasses import dataclass, field
from pathlib import Path

TEXT_EXT = {".txt", ".md", ".py", ".c", ".cpp", ".h", ".js", ".ts", ".java",
            ".go", ".rs", ".sh", ".asm", ".s", ".html", ".xml", ".json", ".yaml",
            ".yml", ".toml", ".ini", ".cfg", ".log", ".csv", ".sql", ".php",
            ".rb", ".pl", ".lua", ".dockerfile", ".env", ".pem", ".crt"}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
MAX_TEXT = 60_000  # chars of a text file to inline


@dataclass
class Attachment:
    kind: str   # "text" | "image" | "binary"
    name: str
    block: dict  # OpenAI content block


@dataclass
class Conversation:
    system: str = ""
    messages: list[dict] = field(default_factory=list)
    pending: list[Attachment] = field(default_factory=list)

    def to_messages(self) -> list[dict]:
        out = []
        if self.system:
            out.append({"role": "system", "content": self.system})
        out.extend(self.messages)
        return out

    def add_file(self, path: str) -> str:
        p = Path(path).expanduser()
        if not p.exists():
            return f"no such file: {p}"
        ext = p.suffix.lower()
        if ext in IMAGE_EXT:
            return self.add_image(str(p))
        try:
            raw = p.read_bytes()
        except Exception as e:
            return f"cannot read {p.name}: {e}"
        is_text = ext in TEXT_EXT
        if not is_text:
            # sniff: treat as text if it decodes cleanly and is mostly printable
            try:
                sample = raw[:4096].decode("utf-8")
                printable = sum(c.isprintable() or c in "\n\r\t" for c in sample)
                is_text = printable / max(len(sample), 1) > 0.9
            except UnicodeDecodeError:
                is_text = False
        if is_text:
            from . import sanitize
            text = raw.decode("utf-8", "replace")
            truncated = ""
            if len(text) > MAX_TEXT:
                text = text[:MAX_TEXT]
                truncated = f"\n…[truncated at {MAX_TEXT} chars]"
            block = {"type": "text",
                     "text": f"file {p.name}:\n" + sanitize.wrap_untrusted(text + truncated, f"file {p.name}")}
            self.pending.append(Attachment("text", p.name, block))
            return f"attached text file {p.name} ({len(raw)} bytes)"
        # binary: give the brain a path + hexdump preview rather than raw bytes
        preview = raw[:256]
        hexdump = " ".join(f"{b:02x}" for b in preview)
        block = {"type": "text",
                 "text": (f"===== BINARY FILE: {p.name} ({len(raw)} bytes) at {p} =====\n"
                          f"first 256 bytes (hex):\n{hexdump}\n"
                          f"Use shell/python tools on the path above to analyse it.")}
        self.pending.append(Attachment("binary", p.name, block))
        return f"attached binary file {p.name} ({len(raw)} bytes) — path given to brain"

    def add_image(self, path: str) -> str:
        p = Path(path).expanduser()
        if not p.exists():
            return f"no such file: {p}"
        try:
            raw = p.read_bytes()
        except Exception as e:
            return f"cannot read {p.name}: {e}"
        mime = mimetypes.guess_type(str(p))[0] or "image/png"
        b64 = base64.b64encode(raw).decode()
        block = {"type": "image_url",
                 "image_url": {"url": f"data:{mime};base64,{b64}"}}
        self.pending.append(Attachment("image", p.name, block))
        return f"attached image {p.name} ({len(raw)} bytes) — needs a vision brain"

    def user(self, text: str):
        """Append a user turn, folding in any pending attachments as blocks."""
        if self.pending:
            blocks = [a.block for a in self.pending]
            if text:
                blocks.insert(0, {"type": "text", "text": text})
            self.messages.append({"role": "user", "content": blocks})
            self.pending.clear()
        else:
            self.messages.append({"role": "user", "content": text})

    def assistant(self, text: str):
        self.messages.append({"role": "assistant", "content": text})

    def reset(self):
        self.messages.clear()
        self.pending.clear()
