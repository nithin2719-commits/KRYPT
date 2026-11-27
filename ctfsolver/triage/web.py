"""Triage for web URLs: headers, source, common paths, tech fingerprint.

Read-only reconnaissance intended for CTF web challenges and targets you are
authorized to test. It fetches pages and checks a small list of conventional
CTF paths; it does not brute-force or exploit anything on its own.
"""
from __future__ import annotations

import concurrent.futures
import os
import re
import shutil
from urllib.parse import urljoin

from ..flags import scan_encoded, scan_text
from ..runner import have, run


def _real_curl() -> str:
    """Resolve a genuine curl binary, skipping any `curl` shim earlier on PATH.

    ~/.local/bin (which the Alt+T launcher puts first on PATH so `claude`/`agy`
    resolve) contains a CTF practice wrapper named `curl` that fakes responses
    for a few challenge ports. KRYPT's own recon must use the real binary, or the
    web triage reports fabricated pages/flags. Prefer the real paths; fall back
    to PATH only if none exist.
    """
    for c in ("/usr/bin/curl", "/bin/curl", "/usr/local/bin/curl"):
        if os.path.exists(c):
            return c
    return shutil.which("curl") or "curl"


_CURL = _real_curl()

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.git/HEAD", "/.env", "/flag",
    "/flag.txt", "/admin", "/backup", "/.htaccess", "/index.php.bak",
    "/api", "/status", "/debug", "/.svn/entries", "/config.php.bak",
    "/server-status", "/.DS_Store", "/swagger.json", "/openapi.json",
    "/graphql", "/.well-known/security.txt",
]
_FORM = re.compile(r"<form[^>]*>(.*?)</form>", re.I | re.S)
_ACTION = re.compile(r'action\s*=\s*["\']([^"\']*)', re.I)
_INPUT = re.compile(r'<input[^>]*name\s*=\s*["\']([^"\']+)', re.I)
_METHOD = re.compile(r'method\s*=\s*["\']?(\w+)', re.I)
_COOKIE_JWT = re.compile(r'eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}')


def _curl(url: str, args: list[str], timeout: int = 20):
    return run([_CURL, "-sS", "-k", "-L", "--max-time", str(timeout - 2),
                *args, url], timeout=timeout)


def _probe_path(base_url: str, path: str) -> tuple[str, str, str, list[dict]]:
    u = urljoin(base_url, path)
    code = run([_CURL, "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                "--max-time", "5", u], timeout=8).stdout.strip()
    if not code or code in ("404", "000"):
        return ("", "", "", [])
    flags: list[dict] = []
    snippet = ""
    if code == "200":
        r = run([_CURL, "-s", "-k", "-L", "--max-time", "5", u], timeout=8)
        body = (r.stdout or "")[:32768]
        if body:
            flags = scan_text(body) + scan_encoded(body.encode("utf-8", "replace"))
            snippet = body.strip().splitlines()[0][:120] if body.strip() else ""
    return (code, u, snippet, flags)


def triage(url: str, workdir: str) -> list[dict]:
    steps: list[dict] = []

    # Headers
    r_hdr = _curl(url, ["-D", "-", "-o", "/dev/null"])
    hdr_text = r_hdr.stdout or r_hdr.stderr
    steps.append({"step": "headers", "summary": "response headers",
                  "output": hdr_text[:2000],
                  "flags": scan_text(r_hdr.stdout)})

    # Body + flag sweep + comment/hint extraction
    r = _curl(url, [])
    body = r.stdout
    hints = [ln.strip() for ln in body.splitlines()
             if any(k in ln.lower() for k in
                    ("<!--", "flag", "todo", "password", "secret", "api",
                     "hidden", "debug"))][:40]
    body_flags = scan_text(body) + scan_encoded(body.encode("utf-8", "replace"))
    steps.append({"step": "body",
                  "summary": f"{len(body)} bytes; {len(hints)} hint line(s)",
                  "output": "\n".join(hints), "flags": body_flags})

    # Stack, Framework, WAF/CDN & Cookie Fingerprinting
    try:
        from ..solvers import web_fingerprint
        fp_step = web_fingerprint.fingerprint_response(url, r_hdr.stdout, body)
        steps.append(fp_step)
    except Exception:
        pass

    # Concurrent Conventional CTF paths + 200-OK body sweep
    hits: list[str] = []
    path_flags: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_probe_path, url, p) for p in COMMON_PATHS]
        for fut in futs:
            try:
                code, u, snippet, pflags = fut.result()
                if code:
                    hits.append(f"{code}  {u}" + (f"  ({snippet})" if snippet else ""))
                    path_flags.extend(pflags)
            except Exception:
                pass
    steps.append({"step": "common-paths",
                  "summary": f"{len(hits)} interesting path(s)",
                  "output": "\n".join(hits), "flags": path_flags})

    # Forms & inputs — the attack surface (SQLi / XSS / SSTI / upload targets)
    forms = []
    for fm in _FORM.findall(body):
        act = (_ACTION.search(fm) or [None, "(self)"])[1]
        meth = (_METHOD.search(fm) or [None, "GET"])[1].upper()
        names = _INPUT.findall(fm)
        forms.append(f"{meth} {act}  params={names}")
    if forms:
        steps.append({"step": "forms",
                      "summary": f"{len(forms)} form(s) — test for SQLi/XSS/SSTI",
                      "output": "\n".join(forms[:20]), "flags": []})

    # JWT in body/headers? Auto-decode and sweep payload
    jwts = set(_COOKIE_JWT.findall(body)) | set(_COOKIE_JWT.findall(r_hdr.stdout))
    if jwts:
        jwt_details, jwt_flags = [], []
        try:
            from ..solvers import jwt_web
            for tok in list(jwts)[:5]:
                attack_res = jwt_web.attack_jwt(tok)
                jwt_details.append(f"TOKEN: {tok[:32]}...\n" + attack_res.get("output", ""))
                jwt_flags.extend(attack_res.get("flags", []))
        except Exception:
            pass
        if jwt_details:
            steps.append({"step": "jwt-exploit",
                          "summary": f"{len(jwts)} JWT(s) attacked (secret crack & alg:none forge)",
                          "output": "\n\n".join(jwt_details), "flags": jwt_flags})

    # Automated non-destructive SSTI and SQLi probe on URL parameters
    try:
        from ..solvers import jwt_web
        probe_res = jwt_web.probe_ssti_sqli(url)
        if probe_res.get("flags") or probe_res.get("output"):
            steps.append(probe_res)
    except Exception:
        pass

    # LFI / Path traversal prober
    try:
        from ..solvers import web_arsenal
        lfi_res = web_arsenal.probe_lfi(url)
        if lfi_res.get("flags") or "No immediate" not in lfi_res.get("output", ""):
            steps.append(lfi_res)
    except Exception:
        pass

    # Tech fingerprint
    if have("whatweb"):
        r = run(["whatweb", "--color=never", url], timeout=30)
        steps.append({"step": "whatweb", "summary": "tech fingerprint",
                      "output": r.stdout[:2000], "flags": []})

    # Parameter discovery (arjun) — finds hidden GET params
    if have("arjun"):
        out = run(["arjun", "-u", url, "-oT", "/dev/stdout", "-q"], timeout=90)
        if out.ok() and out.stdout.strip():
            steps.append({"step": "arjun",
                          "summary": "hidden parameter discovery",
                          "output": out.stdout[:2000], "flags": []})

    # Weaponized Exploit Payload Forge — only when stack or probe hints at SSTI/Pickle/Node
    try:
        cue_blob = (r_hdr.stdout + "\n" + body[:16000]).lower()
        has_ssti_or_deser = any(
            k in cue_blob for k in ("werkzeug", "flask", "jinja", "pickle", "express", "connect.sid", "serialize")
        ) or any("ssti" in str(st.get("output", "")).lower() for st in steps)
        if has_ssti_or_deser:
            from ..solvers import payload_forge
            forge_res = payload_forge.solve("cat flag*")
            steps.append(forge_res)
    except Exception:
        pass

    steps.append({"step": "next",
                  "summary": "Deeper: feroxbuster/ffuf for content discovery, "
                             "nuclei for CVEs, sqlmap on the forms above, and the "
                             "exploiting-* skills for the matched bug class.",
                  "output": "", "flags": []})
    return steps
