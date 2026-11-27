"""Web Detection & Fingerprinting Engine for KRYPT.

Performs read-only / passive technology, framework, WAF/CDN, session-cookie,
API schema, and HTML/JS artifact fingerprinting on HTTP responses and target URLs.
Registered into the solver plugin registry for `god.py` and wired into `triage/web.py`.
"""
from __future__ import annotations

import base64
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Any

from ..flags import scan_encoded, scan_text

try:
    from .registry import SolverContext, register_solver
except ImportError:  # pragma: no cover
    def register_solver(*_a, **_kw):
        def _wrap(fn):
            return fn
        return _wrap
    SolverContext = Any  # type: ignore


_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_API_PATH_RE = re.compile(r'["\'](/(?:api|v[1-9]|graphql|admin|auth|debug|internal|flag)[^"\'\s<>]{0,80})["\']')
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s<\"']+)")
_NEXT_DATA_RE = re.compile(r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>', re.S | re.I)
_FLASK_COOKIE_RE = re.compile(r"(?:^|[;\s])session=(\.?eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|\.?eJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")
_ANY_FLASK_TOKEN_RE = re.compile(r"\.?eJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")


def _b64url_decode(part: str) -> bytes:
    s = part.replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s)


def decode_flask_session(cookie_val: str) -> dict[str, Any] | None:
    """Decode an `itsdangerous` Flask session cookie (compressed `.eJw...` or plain `eyJ...`)
    without needing the signing key (integrity is not verified, payload is readable).
    """
    val = (cookie_val or "").strip().strip('"').strip("'")
    if not val:
        return None
    compressed = val.startswith(".")
    body = val[1:] if compressed else val
    parts = body.split(".")
    if len(parts) < 3:
        return None
    payload_b64 = parts[0]
    try:
        raw = _b64url_decode(payload_b64)
        if compressed:
            raw = zlib.decompress(raw)
        text = raw.decode("utf-8", "replace")
        data = json.loads(text)
        return {"compressed": compressed, "payload": data, "raw_json": text}
    except Exception:
        return None


def _parse_headers(raw_headers: str | dict[str, str]) -> dict[str, str]:
    """Normalize raw curl/HTTP headers or a dict into lowercase header -> value."""
    out: dict[str, str] = {}
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            out[str(k).lower().strip()] = str(v).strip()
        return out
    for line in (raw_headers or "").splitlines():
        if ":" in line and not line.lower().startswith("http/"):
            k, v = line.split(":", 1)
            kl = k.lower().strip()
            val = v.strip()
            if kl in out and kl == "set-cookie":
                out[kl] = out[kl] + "\n" + val
            else:
                out[kl] = val
    return out


def fingerprint_response(
    url: str,
    headers: str | dict[str, str],
    body: str = "",
    format_hint: str = "",
) -> dict[str, Any]:
    """Identify stack, frameworks, WAF/CDN, cookies, security posture, and interesting
    comments/endpoints from an already-fetched HTTP response."""
    hdr = _parse_headers(headers)
    body = body or ""
    body_l = body.lower()

    servers: list[str] = []
    frameworks: list[str] = []
    waf_cdn: list[str] = []
    frontend: list[str] = []
    cookies_info: list[str] = []
    security_notes: list[str] = []
    decoded_sessions: list[dict[str, Any]] = []
    flags: list[dict[str, Any]] = []

    srv = hdr.get("server", "")
    xpb = hdr.get("x-powered-by", "")
    set_cookie = hdr.get("set-cookie", "")

    if srv:
        servers.append(srv)
    if xpb:
        frameworks.append(f"X-Powered-By: {xpb}")

    # Server & Backend Framework signatures
    combined_hdr = " ".join(f"{k}: {v}" for k, v in hdr.items()).lower()
    if "werkzeug" in srv.lower():
        frameworks.append("Flask / Werkzeug (check /console PIN / debug mode)")
    if "gunicorn" in srv.lower():
        servers.append("Gunicorn")
    if "uvicorn" in srv.lower() or "starlette" in combined_hdr:
        frameworks.append("FastAPI / Starlette (check /openapi.json & /docs)")
    if "express" in xpb.lower() or "connect.sid" in set_cookie.lower():
        frameworks.append("Node.js / Express")
    if "php" in xpb.lower() or "phpsessid" in set_cookie.lower() or ".php" in body_l:
        frameworks.append("PHP (check type juggling / LFI / php://filter)")
    if "asp.net" in combined_hdr or "asp.net_sessionid" in set_cookie.lower() or "__viewstate" in body_l:
        frameworks.append("ASP.NET")
    if "csrftoken" in set_cookie.lower() or "csrfmiddlewaretoken" in body_l or "sessionid=" in set_cookie.lower():
        frameworks.append("Django")
    if "jsessionid" in set_cookie.lower() or "whitelabel error page" in body_l:
        frameworks.append("Java / Spring Boot (check /actuator)")
    if "_session_id" in set_cookie.lower() or "x-runtime" in hdr or "csrf-token" in body_l:
        frameworks.append("Ruby on Rails")

    # Flask signed session cookies
    flask_candidates = []
    for m in _FLASK_COOKIE_RE.finditer(set_cookie):
        flask_candidates.append(m.group(1))
    for m in _ANY_FLASK_TOKEN_RE.finditer(set_cookie + "\n" + body):
        tok = m.group(0)
        if tok not in flask_candidates:
            flask_candidates.append(tok)
    for tok in flask_candidates[:5]:
        dec = decode_flask_session(tok)
        if dec:
            frameworks.append("Flask Session Cookie (itsdangerous)")
            decoded_sessions.append({"token": tok[:36] + "...", **dec})
            flags.extend(scan_text(dec["raw_json"], format_hint=format_hint))
            flags.extend(scan_encoded(dec["raw_json"].encode("utf-8", "replace"), format_hint=format_hint))

    # WAF / CDN signatures
    if "cf-ray" in hdr or "__cf_bm" in set_cookie.lower() or "cloudflare" in srv.lower():
        waf_cdn.append("Cloudflare")
    if "x-amz-cf-id" in hdr or "cloudfront" in combined_hdr:
        waf_cdn.append("AWS CloudFront")
    if "x-served-by" in hdr and "fastly" in combined_hdr:
        waf_cdn.append("Fastly")
    if "mod_security" in combined_hdr or "modsecurity" in combined_hdr:
        waf_cdn.append("ModSecurity")
    if "x-varnish" in hdr:
        waf_cdn.append("Varnish")

    # Frontend / CMS / API surfaces
    if "__NEXT_DATA__" in body or "/_next/" in body:
        frontend.append("Next.js")
    if "__NUXT__" in body or "/_nuxt/" in body:
        frontend.append("Nuxt / Vue")
    if "ng-version" in body_l:
        frontend.append("Angular")
    if "data-reactroot" in body_l or "react-dom" in body_l:
        frontend.append("React")
    if "wp-content" in body_l or "wp-json" in body_l:
        frontend.append("WordPress")
    if "swagger-ui" in body_l or "openapi" in body_l:
        frontend.append("OpenAPI / Swagger")
    if "graphql" in body_l or "__schema" in body_l:
        frontend.append("GraphQL")
    if "htmx" in body_l:
        frontend.append("HTMX")

    # Security header audit
    acao = hdr.get("access-control-allow-origin", "")
    if acao == "*":
        security_notes.append("Permissive CORS: Access-Control-Allow-Origin: *")
    for hname in ("content-security-policy", "x-frame-options", "strict-transport-security"):
        if hname not in hdr:
            security_notes.append(f"Missing {hname}")
    if set_cookie:
        cookies_info.append(set_cookie.replace("\n", " | ")[:400])
        if "httponly" not in set_cookie.lower():
            security_notes.append("Cookie without HttpOnly flag")

    # HTML / JS artifact extraction
    comments = [c.strip() for c in _COMMENT_RE.findall(body) if c.strip()][:25]
    scripts = list(dict.fromkeys(_SCRIPT_SRC_RE.findall(body)))[:20]
    api_paths = list(dict.fromkeys(_API_PATH_RE.findall(body)))[:25]
    sourcemaps = list(dict.fromkeys(_SOURCEMAP_RE.findall(body)))[:10]

    for c in comments:
        flags.extend(scan_text(c, format_hint=format_hint))
        flags.extend(scan_encoded(c.encode("utf-8", "replace"), format_hint=format_hint))

    for nm in _NEXT_DATA_RE.finditer(body):
        raw_nd = nm.group(1)
        flags.extend(scan_text(raw_nd, format_hint=format_hint))
        flags.extend(scan_encoded(raw_nd.encode("utf-8", "replace"), format_hint=format_hint))

    # Deduplicate lists while preserving order
    def _dedup(xs: list[str]) -> list[str]:
        return list(dict.fromkeys(x for x in xs if x))

    servers = _dedup(servers)
    frameworks = _dedup(frameworks)
    waf_cdn = _dedup(waf_cdn)
    frontend = _dedup(frontend)

    # Deduplicate flags
    seen_flags: dict[str, dict[str, Any]] = {}
    for f in flags:
        val = f["flag"]
        if val not in seen_flags or f.get("confidence", 0) > seen_flags[val].get("confidence", 0):
            seen_flags[val] = f
    ranked_flags = sorted(seen_flags.values(), key=lambda x: -x.get("confidence", 0))

    lines: list[str] = []
    if servers:
        lines.append(f"Server      : {', '.join(servers)}")
    if frameworks:
        lines.append(f"Frameworks  : {', '.join(frameworks)}")
    if frontend:
        lines.append(f"Frontend/API: {', '.join(frontend)}")
    if waf_cdn:
        lines.append(f"WAF / CDN   : {', '.join(waf_cdn)}")
    if cookies_info:
        lines.append(f"Set-Cookie  : {cookies_info[0]}")
    for ds in decoded_sessions:
        lines.append(f"Flask Cookie: {ds['raw_json'][:400]}")
    if api_paths:
        lines.append(f"API Paths   : {', '.join(api_paths[:12])}")
    if scripts:
        lines.append(f"Scripts     : {', '.join(scripts[:10])}")
    if sourcemaps:
        lines.append(f"Source Maps : {', '.join(sourcemaps)}")
    if comments:
        lines.append(f"HTML Comment: {comments[0][:240]}" + (f" (+{len(comments)-1} more)" if len(comments) > 1 else ""))
    if security_notes:
        lines.append(f"Sec Headers : {', '.join(security_notes[:5])}")

    summary_parts = []
    if frameworks:
        summary_parts.append(frameworks[0].split(" (")[0])
    if servers:
        summary_parts.append(servers[0].split("/")[0])
    if frontend:
        summary_parts.append(frontend[0])
    if waf_cdn:
        summary_parts.append(f"WAF:{waf_cdn[0]}")
    summary = " · ".join(summary_parts) if summary_parts else "HTTP tech & artifact fingerprint"

    return {
        "step": "web-fingerprint",
        "summary": summary,
        "output": "\n".join(lines) if lines else "No distinctive framework headers or artifacts detected.",
        "flags": ranked_flags,
        "tech": {
            "servers": servers,
            "frameworks": frameworks,
            "frontend": frontend,
            "waf_cdn": waf_cdn,
            "api_paths": api_paths,
            "scripts": scripts,
            "sourcemaps": sourcemaps,
            "decoded_sessions": decoded_sessions,
            "security_notes": security_notes,
        },
    }


def _fetch_url(url: str, timeout: int = 8) -> tuple[int, dict[str, str], str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "KRYPT/3.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            # Collect all Set-Cookie headers if multiple
            sc = resp.headers.get_all("Set-Cookie") if hasattr(resp.headers, "get_all") else []
            if sc:
                hdrs["set-cookie"] = "\n".join(sc)
            body = resp.read(512 * 1024).decode("utf-8", "replace")
            return resp.getcode(), hdrs, body
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        body = e.read(128 * 1024).decode("utf-8", "replace") if e.fp else ""
        return e.code, hdrs, body
    except Exception:
        return 0, {}, ""


def _is_web_target(ctx: Any) -> bool:
    t = getattr(ctx, "target", "") or ""
    cat = (getattr(ctx, "category", "") or "").lower()
    return t.startswith(("http://", "https://")) or cat in ("web", "url")


@register_solver(
    name="web_fingerprint",
    category="web",
    priority=82,
    match_fn=_is_web_target,
    description="HTTP technology stack, WAF/CDN, Flask cookie decoder, and HTML/JS artifact fingerprinter",
)
def solve(target: str, workdir: str = "") -> dict[str, Any]:
    """Fetch a web URL and run full fingerprinting + high-signal endpoint sweeps."""
    url = (target or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"step": "web-fingerprint", "summary": "Not an HTTP(S) URL", "output": "", "flags": []}

    code, hdrs, body = _fetch_url(url, timeout=8)
    if code == 0:
        return {"step": "web-fingerprint", "summary": "Target unreachable", "output": f"Failed to connect to {url}", "flags": []}

    fp = fingerprint_response(url, hdrs, body)
    flags = list(fp.get("flags", []))
    flags.extend(scan_text(body))
    flags.extend(scan_encoded(body.encode("utf-8", "replace")))

    # Check high-signal passive metadata/disclosure endpoints
    extra_lines: list[str] = []
    for path in ("/robots.txt", "/flag", "/flag.txt", "/.well-known/security.txt", "/openapi.json", "/.git/HEAD"):
        u = urllib.parse.urljoin(url, path)
        c, _h, b = _fetch_url(u, timeout=4)
        if c == 200 and b.strip():
            extra_lines.append(f"[{c}] {path} ({len(b)} bytes)")
            flags.extend(scan_text(b))
            flags.extend(scan_encoded(b.encode("utf-8", "replace")))

    if extra_lines:
        fp["output"] = (fp["output"] + "\nDisclosed    : " + " · ".join(extra_lines)).strip()

    # Deduplicate flags
    seen: dict[str, dict[str, Any]] = {}
    for f in flags:
        val = f["flag"]
        if val not in seen or f.get("confidence", 0) > seen[val].get("confidence", 0):
            seen[val] = f
    fp["flags"] = sorted(seen.values(), key=lambda x: -x.get("confidence", 0))
    return fp
