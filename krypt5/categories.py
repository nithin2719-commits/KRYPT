"""Detect a challenge's domain and give the solver domain-specific muscle.

Knowing the category lets KRYPT (1) inject concrete, expert guidance for that
domain into the brain prompt, (2) point it at the right MCP tools, and (3) route
hard reasoning (pwn/rev) to a strong brain like agy's Gemini Hydrogen. This is
what turns a generic loop into something that actually solves every domain.
"""
from __future__ import annotations

import re
from pathlib import Path

# category -> (description keywords, file extensions, magic sniffers)
_KW = {
    "crypto": r"\b(rsa|aes|cipher|ciphertext|encrypt|decrypt|decode|encod|xor|caesar|"
              r"vigen|atbash|rot13|affine|polybius|morse|base32|base58|base64|hash|"
              r"ecc|elliptic|discrete log|modulus|public key|private key|crib|"
              r"intercept|transmission|encoded|plaintext)\b",
    "pwn": r"\b(pwn|overflow|buffer|shellcode|rop|ret2|libc|heap|format string|"
           r"gets|strcpy|canary|nc \S+ \d+|binary exploit)\b",
    "rev": r"\b(reverse|reversing|decompile|disassemble|crackme|license|keygen|"
           r"obfuscat|unpack|what is the password|serial)\b",
    "web": r"\b(http|https?://|sql|sqli|xss|ssrf|ssti|lfi|rfi|jwt|cookie|php|"
           r"flask|node|api|csrf|idor|upload|admin panel)\b",
    "forensics": r"\b(pcap|wireshark|memory dump|volatility|disk image|carve|"
                 r"recover|packet|network capture|\.raw|\.vmem|\.pcapng?)\b",
    "stego": r"\b(steg|stegano|hidden|lsb|least significant|embedded|zsteg|"
             r"steghide|spectrogram|exif)\b",
    "osint": r"\b(osint|find the person|geolocat|who is|social media|username|"
             r"reconnaissance|public records)\b",
}
_EXT = {
    "forensics": {".pcap", ".pcapng", ".raw", ".vmem", ".mem", ".dmp", ".e01", ".dd"},
    "stego": {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".wav", ".mp3", ".flac"},
    "web": {".php", ".html", ".js", ".jsp", ".asp"},
    "rev": {".exe", ".dll", ".apk", ".jar", ".class", ".pyc", ".so"},
}

GUIDANCE = {
    "crypto": "CRYPTO: the decode-ladder already tried nested base64/hex/gzip/"
              "rot13/xor/caesar/atbash/base58/railfence. If it's RSA, read n,e,c "
              "and try: small e (cube root), shared factors (gcd of moduli), "
              "Fermat (close primes), Wiener (large e), factordb; use python with "
              "pycryptodome/sympy. For classical, do frequency analysis.",
    "pwn": "PWN: `checksec` the binary; find the overflow offset with a cyclic "
           "pattern; look for a win()/system()/`/bin/sh`; build the exploit with "
           "pwntools (cyclic, p64, ELF, process/remote); leak libc and ret2libc if "
           "needed. Use the MCP tools checksec_analyze, ropgadget_search, "
           "one_gadget_search, pwntools_exploit, gdb_analyze.",
    "rev": "REV: get the disassembly/decompilation — MCP ghidra_analysis or "
           "radare2_analyze, or `objdump -d`, `strings`, `ltrace`. Find the "
           "comparison/check function; the flag is often built byte-by-byte, "
           "xor'd, or compared to a constant. Reconstruct it in python.",
    "web": "WEB: fetch the page and read source/headers/cookies/robots.txt; test "
           "SQLi, LFI/RFI, SSTI, IDOR, auth bypass, JWT weaknesses. Use MCP "
           "nuclei_scan, sqlmap_scan, ffuf_scan, gobuster_scan, dalfox_xss_scan.",
    "forensics": "FORENSICS: `binwalk` and `foremost` to carve embedded files; "
                 "`exiftool` for metadata; for memory dumps use MCP "
                 "volatility3_analyze; for .pcap use `tshark`/`strings` and follow "
                 "TCP streams; always `strings` the file.",
    "stego": "STEGO: try `steghide extract` (empty passphrase + rockyou), `zsteg` "
             "for PNG/BMP LSB, `exiftool`, `binwalk`, `strings`; for audio check a "
             "spectrogram; inspect LSB planes in python/PIL. Use MCP "
             "steghide_analysis, binwalk_analyze, exiftool_extract.",
    "osint": "OSINT: pull every clue from the prompt/metadata; search usernames, "
             "reverse-image/geolocation cues; corroborate across sources.",
    "misc": "MISC: inspect the files, identify the encoding/format, and work step "
            "by step. Try the decode-ladder output and `file`/`strings` first.",
}

# hard-reasoning domains get a strong brain when the user hasn't pinned one
# (crypto is left on auto — the decode-ladder usually solves it before the loop)
_PREFERRED_BRAIN = {"pwn": "agy-hydrogen", "rev": "agy-hydrogen"}


def _sniff(workdir: str) -> dict[str, int]:
    scores: dict[str, int] = {}
    for f in Path(workdir).rglob("*"):
        if not f.is_file():
            continue
        ext = f.suffix.lower()
        for cat, exts in _EXT.items():
            if ext in exts:
                scores[cat] = scores.get(cat, 0) + 2
        try:
            head = f.read_bytes()[:4]
        except Exception:
            continue
        if head[:4] == b"\x7fELF":
            scores["pwn"] = scores.get("pwn", 0) + 2
            scores["rev"] = scores.get("rev", 0) + 1
        elif head[:2] == b"MZ":
            scores["rev"] = scores.get("rev", 0) + 2
        else:
            try:                                  # an encoded blob in a text file = crypto
                from .recipes import _candidate_tokens
                if f.stat().st_size < 1_000_000 and _candidate_tokens(f.read_bytes()):
                    scores["crypto"] = scores.get("crypto", 0) + 2
            except Exception:
                pass
    return scores


def detect(challenge: str, workdir: str) -> str:
    scores = _sniff(workdir)
    text = (challenge or "").lower()
    for cat, rx in _KW.items():
        n = len(re.findall(rx, text))
        if n:
            scores[cat] = scores.get(cat, 0) + n
    if not scores:
        return "misc"
    return max(scores, key=scores.get)


def guidance(cat: str) -> str:
    return GUIDANCE.get(cat, GUIDANCE["misc"])


def preferred_brain(cat: str) -> str | None:
    return _PREFERRED_BRAIN.get(cat)
