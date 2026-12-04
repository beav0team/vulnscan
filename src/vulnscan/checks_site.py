"""Site-level checks: headers, redirects, TLS, DNS/email, file exposure, JS bundle."""

from __future__ import annotations

import re
import secrets as _secrets

from .core import (
    BudgetExhausted,
    Client,
    Resolver,
    Response,
    Target,
    tls_certificate,
    tls_versions,
)
from .models import Finding, Report


class Ctx:
    def __init__(self, report: Report, target: Target, client: Client, resolver: Resolver, profile: str, workers: int = 4) -> None:
        self.report = report
        self.target = target
        self.client = client
        self.resolver = resolver
        self.profile = profile
        self.workers = max(1, min(8, workers))
        self.flags: set[str] = set()

    def add(self, fid: str, title: str, severity: str, category: str, evidence: str, fix: str, check: str = "") -> None:
        self.report.add(
            Finding(
                id=fid,
                title=title,
                severity=severity,
                category=category,
                evidence=evidence.strip()[:400],
                fix=fix.strip(),
                check=check,
            )
        )

    def note(self, text: str) -> None:
        self.report.note(text)

    def www_origin(self) -> str:
        host = self.target.host
        if host.startswith("www."):
            return f"{self.target.scheme}://{host}"
        return f"{self.target.scheme}://www.{host}"


# --------------------------------------------------------------------------- headers


def check_headers(ctx: Ctx, resp: Response) -> None:
    ctx.report.checks.append("headers")
    h = resp.headers

    hsts = h.get("strict-transport-security")
    if ctx.target.scheme == "https":
        if not hsts:
            ctx.add(
                "HSTS-MISSING",
                "HSTS header missing",
                "low",
                "transport",
                "No Strict-Transport-Security on the HTTPS response; first-visit TLS "
                "downgrade is possible.",
                "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains "
                "(add preload once all subdomains are HTTPS-only).",
                "headers",
            )
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < 15_552_000:
                ctx.add(
                    "HSTS-SHORT",
                    f"HSTS max-age too short ({age}s)",
                    "low",
                    "transport",
                    f"strict-transport-security: {hsts[:120]}",
                    "Use max-age=31536000 (one year) or longer.",
                    "headers",
                )
            if "includesubdomains" not in hsts.lower():
                ctx.note(f"HSTS present without includeSubDomains ({hsts[:80]})")

    csp = h.get("content-security-policy")
    if not csp:
        ctx.add(
            "CSP-MISSING",
            "Content-Security-Policy missing",
            "low",
            "headers",
            "No CSP header; injected script would run unrestricted.",
            "Start with: default-src 'self'; script-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'.",
            "headers",
        )
    else:
        low = csp.lower()
        if "script-src" not in low and "default-src" not in low:
            ctx.add(
                "CSP-WEAK",
                "CSP does not restrict script sources",
                "low",
                "headers",
                f"content-security-policy: {csp[:160]}",
                "Add default-src 'self' and script-src 'self' (nonces/hashes for inline).",
                "headers",
            )
        if "unsafe-inline" in low and "script-src" in low:
            ctx.note("CSP allows 'unsafe-inline' for scripts")
        if "unsafe-eval" in low:
            ctx.note("CSP allows 'unsafe-eval'")

    if (h.get("x-content-type-options") or "").lower() != "nosniff":
        ctx.add(
            "XCTO-MISSING",
            "X-Content-Type-Options missing",
            "low",
            "headers",
            f"x-content-type-options: {h.get('x-content-type-options')!r}",
            "Send: X-Content-Type-Options: nosniff",
            "headers",
        )

    xfo = h.get("x-frame-options")
    frame_ancestors = "frame-ancestors" in (csp or "").lower()
    if not xfo and not frame_ancestors:
        ctx.add(
            "CLICKJACK",
            "No clickjacking protection",
            "low",
            "headers",
            "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "Send X-Frame-Options: SAMEORIGIN, or CSP frame-ancestors 'self'.",
            "headers",
        )

    if not h.get("referrer-policy"):
        ctx.add(
            "REFERRER-MISSING",
            "Referrer-Policy missing",
            "low",
            "headers",
            "Full URLs can leak to third parties via Referer.",
            "Send: Referrer-Policy: strict-origin-when-cross-origin",
            "headers",
        )

    if not h.get("permissions-policy"):
        ctx.note("Permissions-Policy missing (camera/microphone/geolocation not restricted)")

    if not h.get("cross-origin-opener-policy"):
        ctx.note("Cross-Origin-Opener-Policy missing")

    xpb = h.get("x-powered-by")
    if xpb:
        ctx.add(
            "XPB",
            f"Technology disclosure: {xpb}",
            "low",
            "disclosure",
            f"x-powered-by: {xpb}",
            "Disable expose_php in php.ini, or strip the header at the edge.",
            "headers",
        )
    for name in ("server", "x-aspnet-version", "x-aspnetmvc-version", "x-debug-token", "x-runtime"):
        val = h.get(name)
        if val:
            sev = "medium" if name == "x-debug-token" else "info"
            ctx.add(
                f"BANNER-{name.upper()}",
                f"Banner header {name}",
                sev,
                "disclosure",
                f"{name}: {val[:120]}",
                "Remove or genericise the header at the edge.",
                "headers",
            )

    if (h.get("access-control-allow-origin") or "") == "*":
        ctx.add(
            "CORS-STAR",
            "CORS allows any origin",
            "medium",
            "cors",
            "access-control-allow-origin: *",
            "Restrict ACAO to the site's own origins; never combine '*' with credentials.",
            "headers",
        )

    for cookie in resp.set_cookies:
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        if "secure" not in low:
            ctx.add(
                "COOKIE-INSECURE",
                f"Cookie without Secure flag: {name}",
                "low",
                "cookies",
                cookie[:160],
                "Add Secure to every cookie.",
                "headers",
            )
        if "httponly" not in low:
            ctx.add(
                "COOKIE-NOHTTPONLY",
                f"Cookie without HttpOnly: {name}",
                "low",
                "cookies",
                cookie[:160],
                "Add HttpOnly unless JavaScript genuinely needs the value.",
                "headers",
            )
        if "samesite" not in low:
            ctx.note(f"Cookie {name} has no SameSite attribute")

    if not h.get("cache-control"):
        ctx.note("No Cache-Control on the document response")


# ----------------------------------------------------------------------- redirects


def check_redirects(ctx: Ctx) -> None:
    ctx.report.checks.append("redirects")
    if ctx.target.scheme != "https":
        return
    try:
        r = ctx.client.get("/", scheme="http", port=80)
    except Exception as exc:  # noqa: BLE001
        ctx.note(f"plain HTTP probe failed: {exc}")
        return
    if r.status in (301, 302, 307, 308) and (r.header("location") or "").startswith("https://"):
        ctx.note("HTTP redirects to HTTPS")
    elif r.status == 200:
        ctx.add(
            "NO-HTTPS-REDIRECT",
            "Plain HTTP serves content without redirecting",
            "high",
            "transport",
            f"GET http://{ctx.target.host}/ -> {r.status}, {r.size} bytes",
            "Redirect all HTTP to HTTPS with 301 at the edge.",
            "redirects",
        )


# ----------------------------------------------------------------------------- TLS


def check_tls(ctx: Ctx) -> None:
    ctx.report.checks.append("tls")
    if ctx.target.scheme != "https":
        return
    versions = tls_versions(ctx.target.host, 443)
    legacy = [v for v in ("1.0", "1.1") if versions.get(v)]
    if legacy:
        ctx.add(
            "TLS-LEGACY",
            f"Legacy TLS enabled: {', '.join(legacy)}",
            "medium",
            "transport",
            "Accepted: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in versions.items()),
            "Require TLS 1.2+, disable 1.0/1.1.",
            "tls",
        )
    if not versions.get("1.2") and not versions.get("1.3"):
        ctx.add(
            "TLS-BROKEN",
            "No modern TLS version accepted",
            "high",
            "transport",
            "Accepted: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in versions.items()),
            "Enable TLS 1.2 and 1.3.",
            "tls",
        )

    cert = tls_certificate(ctx.target.host, 443)
    if not cert.get("valid"):
        ctx.add(
            "TLS-CERT-INVALID",
            "TLS certificate does not validate",
            "high",
            "transport",
            f"verify error: {cert.get('error')}",
            "Install a valid certificate covering the host name.",
            "tls",
        )
    sans = cert.get("sans") or []
    if sans and ctx.target.host not in sans and not any(
        s.startswith("*.") and ctx.target.host.endswith(s[1:]) for s in sans
    ):
        ctx.add(
            "TLS-CERT-NAME",
            "Certificate does not cover this host",
            "high",
            "transport",
            f"SANs: {', '.join(sans[:6])}",
            "Issue a certificate that includes this host name.",
            "tls",
        )
    if cert.get("not_after"):
        try:
            import ssl as _ssl
            import time as _time

            expiry = _ssl.cert_time_to_seconds(cert["not_after"])
            days = int((expiry - _time.time()) // 86400)
            if days < 0:
                ctx.add("TLS-EXPIRED", "Certificate expired", "high", "transport", f"notAfter: {cert['not_after']}", "Renew immediately.", "tls")
            elif days < 14:
                ctx.add("TLS-EXPIRING", f"Certificate expires in {days} days", "medium", "transport", f"notAfter: {cert['not_after']}", "Renew now and enable auto-renewal.", "tls")
            elif days < 30:
                ctx.note(f"Certificate expires in {days} days")
        except Exception:
            pass
    if cert.get("issuer"):
        issuer = cert["issuer"]
        ctx.note(f"Certificate issuer: {issuer.get('organizationName') or issuer.get('commonName') or issuer}")


# ---------------------------------------------------------------------- DNS/email

DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail",
    "dkim", "hostingermail", "hostinger", "mandrill", "sendgrid", "resend",
)

SUBDOMAIN_WORDS = (
    "www", "mail", "ftp", "webmail", "smtp", "cpanel",
    "autodiscover", "autoconfig", "dev", "staging", "stage", "test", "qa",
    "admin", "portal", "api", "app", "vpn", "git", "gitlab", "jenkins",
    "ci", "db", "phpmyadmin", "shop", "blog", "docs", "status",
    "monitor", "cdn", "static", "files", "download", "m", "crm",
)


def check_dns(ctx: Ctx) -> None:
    ctx.report.checks.append("dns")
    if ctx.target.is_ip:
        ctx.note("target is an IP address; DNS checks skipped")
        return
    d = ctx.target.domain
    resolver = ctx.resolver

    txt = resolver.answers(d, "TXT")
    spf = [t.strip('"') for t in txt if "v=spf1" in t]
    if not spf:
        ctx.add(
            "SPF-MISSING",
            "No SPF record",
            "medium",
            "email",
            f"TXT records on {d}: {len(txt)} found, no v=spf1",
            f"Publish: {d} TXT \"v=spf1 include:<your provider> -all\"",
            "dns",
        )
    else:
        record = spf[0]
        if re.search(r"[+?]all", record):
            ctx.add("SPF-PERMISSIVE", "SPF allows all senders", "high", "email", record[:200], "End with -all.", "dns")
        elif "~all" in record:
            ctx.add(
                "SPF-SOFTFAIL",
                "SPF uses ~all (spoofed mail is only marked, not rejected)",
                "medium",
                "email",
                record[:200],
                "Tighten to -all once every legitimate sender is covered.",
                "dns",
            )
        if record.count("include:") + record.count("a:") + record.count("mx") > 10:
            ctx.note("SPF has many lookups; check the 10-DNS-lookup limit")

    dmarc_records = [t.strip('"') for t in resolver.answers(f"_dmarc.{d}", "TXT") if "v=DMARC1" in t]
    if not dmarc_records:
        ctx.add(
            "DMARC-MISSING",
            "No DMARC record",
            "medium",
            "email",
            f"no v=DMARC1 TXT at _dmarc.{d}",
            f"Publish: _dmarc.{d} TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc@{d}\"",
            "dns",
        )
    else:
        rec = dmarc_records[0]
        m = re.search(r"\bp\s*=\s*(none|quarantine|reject)", rec, re.I)
        policy = (m.group(1).lower() if m else "none")
        if policy == "none":
            ctx.add(
                "DMARC-NONE",
                "DMARC policy is p=none (no enforcement)",
                "medium",
                "email",
                rec[:200],
                "Move to p=quarantine, then p=reject, after reading rua reports.",
                "dns",
            )
        if "rua=" not in rec:
            ctx.note("DMARC has no rua= reporting address")

    dkim = None
    for sel in DKIM_SELECTORS:
        if resolver.answers(f"{sel}._domainkey.{d}", "TXT"):
            dkim = sel
            break
    if not dkim:
        ctx.add(
            "DKIM-NOT-FOUND",
            "No DKIM key under common selectors",
            "low",
            "email",
            f"tried: {', '.join(DKIM_SELECTORS[:8])}...",
            "Confirm DKIM signing is enabled at the mail provider; publish the selector it uses.",
            "dns",
        )

    if not resolver.answers(d, "CAA"):
        ctx.add(
            "CAA-MISSING",
            "No CAA record (any CA may issue certificates)",
            "low",
            "dns",
            f"no CAA RRset on {d}",
            f'Publish: {d} CAA 0 issue "letsencrypt.org" (plus your other CA).',
            "dns",
        )

    mx = resolver.answers(d, "MX")
    if not mx:
        ctx.note("No MX records: the domain cannot receive mail")
    else:
        ctx.note(f"MX: {', '.join(m.split()[-1] for m in mx[:3])}")

    ns = resolver.answers(d, "NS")
    if ns:
        ctx.note(f"NS: {', '.join(ns[:3])}")

    # Subdomain inventory and dangling-CNAME (takeover) detection
    names = [f"{word}.{d}" for word in SUBDOMAIN_WORDS]
    try:
        resolver.prefetch([(n, "A") for n in names])
    except Exception:  # noqa: BLE001
        pass
    found: list[str] = []
    live: list[str] = []
    for fq in names:
        if resolver.answers(fq, "A"):
            live.append(fq)
    try:
        resolver.prefetch([(n, "CNAME") for n in live])
    except Exception:  # noqa: BLE001
        pass
    for fq in live:
        found.append(fq.split(".")[0])
        for target in resolver.answers(fq, "CNAME"):
            target = target.rstrip(".")
            if resolver.status(target) == 3:  # NXDOMAIN
                ctx.add(
                    "DANGLING-CNAME",
                    f"Dangling CNAME: {fq} -> {target}",
                    "high",
                    "dns",
                    f"{fq} CNAME {target} (target does not resolve)",
                    "Claim or remove the record; an attacker can register the target and take the host over.",
                    "dns",
                )
    if found:
        ctx.note(f"subdomains resolving: {', '.join(found)}")


# ------------------------------------------------------------------------ exposure

EXPOSURE_PATHS = (
    ".env", ".env.local", ".env.production", ".env.bak",
    ".git/config", ".git/HEAD",
    ".svn/entries", ".DS_Store",
    "config.php", "config.json", "settings.php", "credentials.json",
    "backup.zip", "backup.tar.gz", "backup.sql", "db.sql", "dump.sql",
    "site.zip", "www.zip", "public_html.zip", "src.zip",
    "phpinfo.php", "info.php", "test.php", "debug.php", "install.php", "setup.php",
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "README.md", "error_log", "logs/error_log",
    ".htaccess", ".htpasswd", "server-status",
    "api/.env", "api/config.php", "api/db.php", "api/composer.json",
    "wp-config.php", "wp-login.php", "xmlrpc.php",
    "robots.txt", "sitemap.xml", ".well-known/security.txt",
)

EXPOSED_TYPES = (
    "text/plain", "application/json", "application/octet-stream", "application/sql",
    "application/zip", "application/x-gzip", "application/x-sql",
)


def _baseline(ctx: Ctx) -> tuple[int, int, str]:
    """Calibrate against how the site answers a path that certainly does not exist."""
    samples = []
    for _ in range(2):
        try:
            r = ctx.client.get(f"/__vulnscan_probe_{_secrets.token_hex(6)}")
            samples.append((r.status, r.size, r.content_type))
        except BudgetExhausted:
            raise
        except Exception:  # noqa: BLE001
            continue
    if not samples:
        return (404, 0, "")
    return max(set(samples), key=samples.count)


def _fetch(ctx: Ctx, path: str):
    try:
        return path, ctx.client.get("/" + path), None
    except BudgetExhausted as exc:
        return path, None, exc
    except Exception as exc:  # noqa: BLE001
        return path, None, exc


def check_exposure(ctx: Ctx) -> None:
    ctx.report.checks.append("exposure")
    try:
        base_status, base_size, base_type = _baseline(ctx)
    except BudgetExhausted:
        raise

    findings_before = len(ctx.report.findings)
    blocked = 0

    from concurrent.futures import ThreadPoolExecutor

    original_delay = ctx.client.budget.delay
    ctx.client.budget.delay = 0
    try:
        with ThreadPoolExecutor(max_workers=ctx.workers) as pool:
            results = list(pool.map(lambda p: _fetch(ctx, p), EXPOSURE_PATHS))
    finally:
        ctx.client.budget.delay = original_delay

    for path, r, exc in results:
        if exc is not None:
            if isinstance(exc, BudgetExhausted):
                ctx.report.note("request budget exhausted during exposure scan")
                break
            ctx.note(f"{path}: request failed ({exc})")
            continue
        if r.status in (401, 403):
            blocked += 1
            continue
        if r.status == 404 or r.status == 410:
            continue
        if r.status >= 500:
            ctx.add(
                "EXPOSURE-5XX",
                f"Server error on {path}",
                "low",
                "exposure",
                f"GET /{path} -> {r.status}, {r.size} bytes",
                "Return 404 for missing files; check the error log.",
                "exposure",
            )
            continue
        if r.status in (301, 302, 303, 307, 308):
            ctx.note(f"{path}: redirects to {(r.header('location') or '')[:80]}")
            continue
        if r.status != 200:
            continue

        looks_masked = (
            r.size == base_size
            and r.content_type == base_type
            and r.status == base_status
        )
        if not looks_masked and r.content_type in EXPOSED_TYPES:
            ctx.add(
                "EXPOSED-FILE",
                f"Exposed file: {path}",
                "high" if path.endswith((".env", ".sql", ".zip", ".bak")) else "medium",
                "exposure",
                f"GET /{path} -> 200, {r.size} bytes, {r.content_type}: {r.text[:100]!r}",
                "Remove the file from the web root or block it at the edge (deny dotfiles, backups, archives).",
                "exposure",
            )
        elif not looks_masked and r.content_type == "text/html":
            if "index of /" in r.text.lower()[:2000]:
                ctx.add(
                    "DIR-LISTING",
                    f"Directory listing at /{path}",
                    "medium",
                    "exposure",
                    f"GET /{path} -> 200 with 'Index of /'",
                    "Disable autoindex.",
                    "exposure",
                )

    if blocked:
        ctx.note(f"{blocked}/{len(EXPOSURE_PATHS)} sensitive paths blocked (403/401)")
    if base_status == 200:
        ctx.note(
            f"soft-404: unknown paths return {base_status} ({base_size} bytes, {base_type}) "
            "- fallback masks missing files"
        )
    if len(ctx.report.findings) == findings_before:
        ctx.note("no exposed files found in the probe list")


# ---------------------------------------------------------------------- JS bundle

SECRET_PATTERNS = (
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b", "high"),
    ("Stripe live secret", r"\bsk_live_[0-9A-Za-z]{20,}\b", "critical"),
    ("Stripe live publishable", r"\bpk_live_[0-9A-Za-z]{20,}\b", "low"),
    ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{30,}\b", "high"),
    ("Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "high"),
    ("JWT / client key", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "medium"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "critical"),
    ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b", "high"),
    ("OpenAI key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b", "high"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b", "high"),
    ("Twilio SID", r"\bAC[0-9a-f]{32}\b", "medium"),
    ("Firebase key", r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{100,}\b", "medium"),
    ("Mapbox token", r"\bpk\.eyJ[A-Za-z0-9_-]{20,}", "low"),
    ("Credentials in URL", r"https?://[^/\s:@\"']{2,}:[^/\s:@\"']{3,}@", "medium"),
)

ENDPOINT_RE = re.compile(r"""["'`](/api/[A-Za-z0-9_./\-]+)["'`]""")
PHP_RE = re.compile(r"""["'`]([a-z0-9][a-z0-9_\-/]*\.php)["'`]""")
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
INLINE_RE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.I | re.S)
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")


def _redact(value: str) -> str:
    if len(value) <= 12:
        return value[:4] + "..."
    return value[:8] + "..." + value[-4:]


def _extract_fields(js: str) -> list[str]:
    fields: set[str] = set()
    for m in re.finditer(r"\{([^{}]{10,800})\}", js):
        body = m.group(1)
        pairs = re.findall(r"([A-Za-z_$][\w$]*)\s*:\s*\"\"", body)
        if len(pairs) >= 3:
            fields.update(pairs)
        if len(fields) > 20:
            break
    return sorted(fields)[:20]


def _extract_endpoints(js: str) -> list[str]:
    found: set[str] = set()
    for m in ENDPOINT_RE.finditer(js):
        found.add(m.group(1))
    has_api_base = bool(re.search(r"""["'`]/api(?:/v\d+)?["'`]""", js))
    if has_api_base:
        for m in PHP_RE.finditer(js):
            name = m.group(1)
            if "/" not in name:
                found.add("/api/" + name)
    return sorted(found)[:30]


def check_bundle(ctx: Ctx, page: Response) -> tuple[list[str], list[str]]:
    ctx.report.checks.append("bundle")
    html = page.text
    scripts = SCRIPT_SRC_RE.findall(html)
    inline = INLINE_RE.findall(html)
    sources: list[tuple[str, str]] = []

    for idx, src in enumerate(scripts[:6]):
        try:
            r = ctx.client.get(src if src.startswith("/") else "/" + src)
        except BudgetExhausted:
            raise
        except Exception as exc:  # noqa: BLE001
            ctx.note(f"script {src}: fetch failed ({exc})")
            continue
        if r.status == 200:
            sources.append((src, r.text))
            map_match = SOURCEMAP_RE.search(r.text[-4000:])
            map_path = map_match.group(1) if map_match else src + ".map"
            if map_path.startswith("data:"):
                continue
            if not map_path.startswith("/"):
                map_path = "/" + map_path.lstrip("./")
            try:
                mr = ctx.client.get(map_path)
            except BudgetExhausted:
                raise
            except Exception:
                continue
            if mr.status == 200 and '"sources"' in mr.text[:5000]:
                ctx.add(
                    "SOURCEMAP",
                    "JavaScript source map is public",
                    "medium",
                    "disclosure",
                    f"{map_path} -> 200, {mr.size} bytes",
                    "Stop publishing .map files in production builds.",
                    "bundle",
                )
    for idx, code in enumerate(inline[:4]):
        if code.strip():
            sources.append((f"inline#{idx}", code))
    if not sources:
        ctx.note("no readable script bundles found")
        return [], []

    all_js = "\n".join(text for _, text in sources)
    for label, pattern, severity in SECRET_PATTERNS:
        for m in re.finditer(pattern, all_js):
            value = m.group(0)
            ctx.add(
                "SECRET-" + re.sub(r"\W+", "-", label.upper()).strip("-"),
                f"Possible {label} in client-side code",
                severity,
                "secrets",
                f"{_redact(value)} (in {len(all_js)} bytes of JS)",
                "Remove the key from the bundle, rotate it, and proxy the call through your backend.",
                "bundle",
            )
            break

    endpoints = _extract_endpoints(all_js)
    fields = _extract_fields(all_js)
    if endpoints:
        ctx.note(f"API endpoints in bundle: {', '.join(endpoints)}")
    if fields:
        ctx.note(f"request fields in bundle: {', '.join(fields)}")
    if not endpoints:
        ctx.note("no API endpoints discovered in the bundle")
    return endpoints, fields
