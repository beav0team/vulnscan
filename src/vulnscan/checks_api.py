"""API checks: method handling, content-type/origin policy, error verbosity,
validation behaviour and rate limiting. All payloads are deliberately invalid so
they cannot trigger a real message, email or account creation."""

from __future__ import annotations

import json
import re

from .checks_site import Ctx
from .core import BudgetExhausted, Response

DENY_RE = re.compile(
    r"(delete|remove|destroy|drop|purge|unsubscribe|cancel|refund|charge|pay|"
    r"order|purchase|logout|signout|reset|transfer|withdraw|revoke)",
    re.I,
)
SEND_RE = re.compile(
    r"(send|otp|sms|mail|code|verify|register|contact|subscribe|invite|notify|"
    r"message|whatsapp|login|auth)",
    re.I,
)
VERBOSE_RE = re.compile(
    r"(Fatal error|Parse error|Uncaught \w+Error|SQLSTATE\[|Stack trace:|"
    r"Traceback \(most recent call last\)|Warning: \w+\(\)|Notice: Undefined|"
    r"on line \d+|in /var/www|in /home/|at [A-Za-z]:\\\\)",
    re.I,
)
STATE_KEYS = {
    "database", "db", "debug", "env", "environment", "version", "configured",
    "enabled", "ready", "healthy", "status", "stack", "uptime", "build",
}


def brief(resp: Response) -> str:
    payload = resp.json()
    if isinstance(payload, dict):
        for key in ("message", "error", "detail", "msg", "reason"):
            val = payload.get(key)
            if isinstance(val, str):
                return val[:180]
        return json.dumps(payload)[:180]
    return " ".join(resp.text[:180].split())


def _path(endpoint: str) -> str:
    endpoints = endpoint if endpoint.startswith("/") else "/" + endpoint
    return endpoints


def probe_endpoints(ctx: Ctx, endpoints: list[str], fields: list[str]) -> None:
    ctx.report.checks.append("api")
    if not endpoints:
        ctx.note("API probe skipped: no endpoints discovered (use --endpoint to add one)")
        return

    full_left = 3 if ctx.profile == "deep" else 1
    for endpoint in endpoints[:20]:
        path = _path(endpoint)
        if DENY_RE.search(path):
            ctx.note(f"skipped destructive-looking endpoint {path}")
            continue
        deep = bool(SEND_RE.search(path)) and full_left > 0
        if deep:
            full_left -= 1
        try:
            probe_one(ctx, path, fields, deep)
        except BudgetExhausted:
            raise
        except Exception as exc:  # noqa: BLE001
            ctx.note(f"{path}: probe error ({exc})")


def probe_one(ctx: Ctx, path: str, fields: list[str], deep: bool) -> None:
    get_r = ctx.client.get(path)
    allow = get_r.header("allow") or ""

    if get_r.status == 200:
        payload = get_r.json()
        if isinstance(payload, dict):
            exposed = sorted(
                key for key in payload
                if any(word in key.lower() for word in STATE_KEYS)
            )
            if exposed:
                ctx.add(
                    "STATE-DISCLOSURE",
                    f"Unauthenticated state disclosure at {path}",
                    "low",
                    "disclosure",
                    f"{exposed} in {json.dumps(payload)[:140]}",
                    "Return only what the caller needs (e.g. {\"ok\":true}).",
                    "api",
                )
        elif get_r.content_type == "text/html":
            ctx.note(f"{path} is not an API (returns HTML)")
            return
    elif get_r.status in (401, 403):
        ctx.note(f"{path}: GET requires authorisation ({get_r.status})")
    elif get_r.status == 405:
        ctx.note(f"{path}: POST-only (Allow: {allow or 'n/a'})")
    elif get_r.status == 404:
        ctx.note(f"{path}: not found")
        return

    # Method matrix
    for method in ("PUT", "DELETE", "PATCH"):
        try:
            r = ctx.client.request(method, path, body=b"{}", headers={"Content-Type": "application/json"})
        except Exception:  # noqa: BLE001
            continue
        if r.status < 300 and r.status not in (204,):
            ctx.add(
                "METHOD-ALLOWED",
                f"{method} accepted on {path}",
                "medium",
                "api",
                f"{method} {path} -> {r.status}",
                "Allow only the methods the endpoint implements; return 405 otherwise.",
                "api",
            )

    # Empty JSON body
    try:
        empty = ctx.client.post_json(path, {})
    except Exception:  # noqa: BLE001
        return
    if VERBOSE_RE.search(empty.text):
        ctx.add(
            "ERROR-VERBOSE",
            f"Stack trace / internal error leaked by {path}",
            "medium",
            "api",
            VERBOSE_RE.search(empty.text).group(0)[:200],
            "Disable display_errors; return a generic JSON error and log details server-side.",
            "api",
        )
    if empty.status >= 500:
        ctx.add(
            "API-5XX",
            f"Server error on empty request to {path}",
            "low",
            "api",
            f"POST {path} {{}} -> {empty.status}: {brief(empty)}",
            "Validate input before doing work; never 500 on an empty body.",
            "api",
        )
    if SEND_RE.search(path) and empty.status == 200:
        payload = empty.json()
        ok = not (isinstance(payload, dict) and payload.get("ok") is False)
        if ok:
            ctx.add(
                "SEND-NO-INPUT",
                f"Message-like endpoint accepts an empty body: {path}",
                "medium",
                "abuse",
                f"POST {path} {{}} -> 200: {brief(empty)}",
                "Require and validate every field before any send.",
                "api",
            )

    msg_empty = brief(empty)

    # Malformed JSON
    malformed = ctx.client.post(path, b"{", headers={"Content-Type": "application/json"})
    if malformed.status >= 500:
        ctx.add(
            "MALFORMED-500",
            f"Malformed JSON causes a server error on {path}",
            "low",
            "api",
            f"POST {path} '{{' -> {malformed.status}",
            "Catch json_decode failures and return 400.",
            "api",
        )
    if VERBOSE_RE.search(malformed.text):
        ctx.add(
            "ERROR-VERBOSE",
            f"Parser error leaked by {path}",
            "medium",
            "api",
            VERBOSE_RE.search(malformed.text).group(0)[:200],
            "Disable display_errors.",
            "api",
        )

    # Simple form post (browser-sendable without CORS preflight)
    form = ctx.client.request(
        "POST",
        path,
        body=b"a=1",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if form.status < 300:
        ctx.add(
            "FORM-ACCEPTED",
            f"Endpoint accepts form-encoded bodies: {path}",
            "medium",
            "api",
            f"POST (urlencoded) {path} -> {form.status}",
            "Require Content-Type: application/json and reject anything else with 415.",
            "api",
        )
    elif form.status != 415:
        ctx.note(f"{path}: form-encoded -> {form.status}")

    # Cross-origin behaviour
    origin_evil = ctx.client.post_json(path, {}, headers={"Origin": "https://vulnscan.invalid"})
    if origin_evil.status < 300:
        ctx.add(
            "CSRF-ORIGIN",
            f"Cross-origin POST accepted by {path}",
            "high",
            "csrf",
            f"Origin: https://vulnscan.invalid -> {origin_evil.status}",
            "Verify Origin against an allowlist of your own hosts.",
            "api",
        )
    else:
        ctx.note(f"{path}: cross-origin POST rejected ({origin_evil.status})")

    if not deep:
        return

    origin_null = ctx.client.post_json(path, {}, headers={"Origin": "null"})
    if origin_null.status < 300:
        ctx.add(
            "CSRF-NULL",
            f"Origin: null accepted by {path}",
            "medium",
            "csrf",
            f"Origin: null -> {origin_null.status}",
            "Reject null/sandboxed origins.",
            "api",
        )

    origin_www = ctx.client.post_json(path, {}, headers={"Origin": ctx.www_origin()})
    apex_origin = f"{ctx.target.scheme}://{ctx.target.host}"
    origin_apex = ctx.client.post_json(path, {}, headers={"Origin": apex_origin})
    if origin_www.status == 403 and origin_apex.status != 403:
        if "www-origin" not in ctx.flags:
            ctx.flags.add("www-origin")
            ctx.add(
                "OWN-ORIGIN-MISMATCH",
                f"{path} rejects its own www origin",
                "medium",
                "csrf",
                f"Origin {apex_origin} -> {origin_apex.status} (accepted); "
                f"Origin {ctx.www_origin()} -> {origin_www.status} (rejected)",
                "Add the www host to the origin allowlist, or 301 www to the apex at the edge.",
                "api",
            )
    elif origin_www.status < 300 and origin_evil.status < 300:
        ctx.note(f"{path}: origin allowlist appears not to be enforced")

    # Body size handling (64 KB)
    big = {"x": "A" * 65536}
    try:
        r = ctx.client.post_json(path, big)
        if r.status < 300:
            ctx.note(f"{path}: accepts a 64 KB body (no size cap)")
        elif r.status >= 500:
            ctx.add(
                "BODY-5XX",
                f"Large body causes a server error on {path}",
                "low",
                "api",
                f"64 KB body -> {r.status}",
                "Reject oversized bodies with 413 before parsing.",
                "api",
            )
    except Exception:  # noqa: BLE001
        pass

    if ctx.profile != "safe" and SEND_RE.search(path):
        check_rate_limit(ctx, path, fields)
        check_validation(ctx, path, fields, msg_empty)


def check_rate_limit(ctx: Ctx, path: str, fields: list[str]) -> None:
    payload = {f: "" for f in fields} if fields else {}
    burst = 10 if ctx.profile == "deep" else 6
    statuses: list[int] = []
    latencies: list[float] = []
    original_delay = ctx.client.budget.delay
    ctx.client.budget.delay = 0.05
    try:
        for _ in range(burst):
            r = ctx.client.post_json(path, payload)
            statuses.append(r.status)
            latencies.append(r.elapsed)
    except BudgetExhausted:
        ctx.client.budget.delay = original_delay
        raise
    finally:
        ctx.client.budget.delay = original_delay

    throttled = any(s == 429 for s in statuses)
    if not throttled and len(latencies) >= 4:
        first = sum(latencies[:2]) / 2
        last = sum(latencies[-2:]) / 2
        if first > 0 and last > first * 3 and last > 0.5:
            throttled = True
    if throttled:
        ctx.note(f"{path}: throttling observed on burst ({statuses})")
        return
    ctx.add(
        "NO-RATELIMIT",
        f"No throttling observed on message-like endpoint {path}",
        "medium",
        "abuse",
        f"{burst} rapid invalid requests, statuses {statuses}, all {latencies[0]:.2f}-{latencies[-1]:.2f}s",
        "Add per-phone, per-IP and a global hourly/daily cap before the endpoint can send anything; "
        "return 429 with Retry-After. Absence here is evidence for the rejection path, not proof for accepted requests.",
        "api",
    )


VALIDATION_VALUES = (None, "", "x", 0, [], 99999999999999999999)


def check_validation(ctx: Ctx, path: str, fields: list[str], baseline_message: str) -> None:
    if not fields:
        ctx.note(f"{path}: no request fields discovered in the bundle; validation matrix skipped")
        return
    messages: dict[str, str] = {}
    for value in VALIDATION_VALUES:
        payload = {name: value for name in fields}
        try:
            r = ctx.client.post_json(path, payload)
        except BudgetExhausted:
            raise
        except Exception:  # noqa: BLE001
            continue
        messages.setdefault(brief(r), "")
        if VE_LEAK(ctx, r):
            return
    if len(messages) <= 1:
        ctx.note(f"{path}: identical response for every malformed type ({baseline_message[:60]!r})")
    else:
        ctx.note(f"{path}: {len(messages)} distinct validation messages")

    # Type confusion: a field that must be a string accepting an array/object
    for name in fields[:8]:
        payload = {f: "" for f in fields}
        payload[name] = {"nested": "x"}
        try:
            r = ctx.client.post_json(path, payload)
        except Exception:  # noqa: BLE001
            continue
        if r.status < 300:
            ctx.add(
                "TYPE-CONFUSION",
                f"Object accepted for field {name!r} on {path}",
                "low",
                "api",
                f"{name}={{'nested':'x'}} -> {r.status}",
                "Validate types explicitly (string/number/bool) and reject arrays/objects.",
                "api",
            )
            break


def VE_LEAK(ctx: Ctx, r: Response) -> bool:
    if VERBOSE_RE.search(r.text):
        ctx.add(
            "ERROR-VERBOSE",
            f"Internal error details leaked by {path_of(r)}",
            "medium",
            "api",
            VERBOSE_RE.search(r.text).group(0)[:200],
            "Disable display_errors and return a generic JSON error.",
            "api",
        )
        return True
    return False


def path_of(r: Response) -> str:
    return r.url.split("://", 1)[-1].split("/", 1)[-1]
