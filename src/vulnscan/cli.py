"""Command line interface."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime

from . import checks_api, checks_site
from .checks_site import Ctx
from .core import Budget, BudgetExhausted, Client, DEFAULT_UA, Resolver, Target
from .models import Report
from .report import exit_code, render_console, write_json, write_markdown

ALL_CHECKS = ("headers", "redirects", "tls", "dns", "exposure", "bundle", "api")

REFUSAL = """\
vulnscan only runs against systems you are authorised to test.

Re-run with --acknowledge-ownership once you have confirmed that you own the
target or hold written permission to test it. Scanning third-party systems is
illegal in most jurisdictions and is not what this tool is for.
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vulnscan",
        description="Black-box vulnerability scanner for websites you own.",
        epilog="Every check is bounded: fixed request budget, delay between "
        "requests, no payload that could succeed, and a hard refusal without "
        "--acknowledge-ownership.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="scan a single target")
    a.add_argument("target", help="https://example.com (scheme optional)")
    a.add_argument(
        "--acknowledge-ownership",
        action="store_true",
        help="confirm you own or are authorised to test the target (required)",
    )
    a.add_argument("--profile", choices=("safe", "standard", "deep"), default="standard",
                   help="safe = GET only; standard = invalid-payload API probes; deep = larger burst (default: standard)")
    a.add_argument("--max-requests", type=int, default=300, help="hard request cap (default 300)")
    a.add_argument("--delay", type=float, default=0.1, help="seconds between requests (default 0.1)")
    a.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds")
    a.add_argument("--workers", type=int, default=4, help="parallel GET workers for file probes (default 4)")
    a.add_argument("--ua", default=None, help="override User-Agent")
    a.add_argument("--endpoint", action="append", default=[], metavar="PATH",
                   help="extra API endpoint to probe (repeatable)")
    a.add_argument("--field", action="append", default=[], metavar="NAME",
                   help="extra request field name for validation probes (repeatable)")
    a.add_argument("--only", default=None, help="comma list of checks to run")
    a.add_argument("--skip", default=None, help="comma list of checks to skip")
    a.add_argument("--json", dest="json_out", default=None, metavar="PATH")
    a.add_argument("--md", dest="md_out", default=None, metavar="PATH")
    a.add_argument("--fail-on", default="high",
                   choices=("critical", "high", "medium", "low", "info", "none"),
                   help="exit 1 when a finding at or above this severity exists (default high)")
    a.add_argument("--no-color", action="store_true")
    a.add_argument("-v", "--verbose", action="store_true")

    sub.add_parser("checks", help="list available checks")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "checks":
        for name in ALL_CHECKS:
            print(name)
        return 0

    if getattr(args, "no_color", False):
        import os

        os.environ["NO_COLOR"] = "1"

    if not args.acknowledge_ownership:
        sys.stderr.write(REFUSAL)
        return 2

    try:
        target = Target.parse(args.target)
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    selected = _select_checks(args)
    budget = Budget(max_requests=args.max_requests, delay=args.delay)
    client = Client(target, budget, timeout=args.timeout, ua=args.ua or DEFAULT_UA)
    resolver = Resolver()
    report = Report(
        target=target.url,
        started=datetime.now().isoformat(timespec="seconds"),
        profile=args.profile,
        budget=args.max_requests,
    )
    ctx = Ctx(report, target, client, resolver, args.profile, workers=args.workers)

    sys.stderr.write(
        f"vulnscan: {target.url}  profile={args.profile}  "
        f"budget={args.max_requests}  delay={args.delay}s\n"
    )
    started = time.time()

    try:
        page = client.get("/")
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"error: could not reach target: {exc}\n")
        return 2

    if page.status >= 400:
        sys.stderr.write(f"warning: root returned HTTP {page.status}\n")

    if "headers" in selected:
        _run(ctx, "headers", lambda: checks_site.check_headers(ctx, page), args.verbose)
    if "redirects" in selected:
        _run(ctx, "redirects", lambda: checks_site.check_redirects(ctx), args.verbose)
    if "tls" in selected:
        _run(ctx, "tls", lambda: checks_site.check_tls(ctx), args.verbose)
    if "dns" in selected:
        _run(ctx, "dns", lambda: checks_site.check_dns(ctx), args.verbose)
    if "exposure" in selected:
        _run(ctx, "exposure", lambda: checks_site.check_exposure(ctx), args.verbose)

    endpoints: list[str] = []
    fields: list[str] = []
    if "bundle" in selected:
        try:
            endpoints, fields = checks_site.check_bundle(ctx, page)
        except BudgetExhausted:
            report.note("request budget exhausted during bundle analysis")
        except Exception as exc:  # noqa: BLE001
            report.note(f"bundle check failed: {exc}")

    endpoints = sorted(set(endpoints) | set(args.endpoint))
    fields = sorted(set(fields) | set(args.field))

    if "api" in selected:
        try:
            checks_api.probe_endpoints(ctx, endpoints, fields)
        except BudgetExhausted:
            report.note("request budget exhausted during API probes")

    report.duration = time.time() - started
    report.requests_used = budget.used
    client.close()

    sys.stdout.write(render_console(report))
    if args.json_out:
        write_json(report, args.json_out)
        sys.stderr.write(f"json written to {args.json_out}\n")
    if args.md_out:
        write_markdown(report, args.md_out)
        sys.stderr.write(f"markdown written to {args.md_out}\n")

    return exit_code(report, args.fail_on)


def _run(ctx: Ctx, name: str, fn, verbose: bool) -> None:
    if verbose:
        sys.stderr.write(f"  > {name}\n")
    try:
        fn()
    except BudgetExhausted:
        ctx.report.note(f"request budget exhausted during {name}")
    except Exception as exc:  # noqa: BLE001
        ctx.report.note(f"{name} check failed: {exc}")


def _select_checks(args) -> set[str]:
    selected = set(ALL_CHECKS)
    if args.only:
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
        unknown = wanted - set(ALL_CHECKS)
        if unknown:
            sys.stderr.write(f"warning: unknown checks ignored: {', '.join(sorted(unknown))}\n")
        selected &= wanted
    if args.skip:
        selected -= {x.strip() for x in args.skip.split(",") if x.strip()}
    if "api" in selected:
        selected.add("bundle")  # endpoint discovery lives in the bundle check
    if args.profile == "safe":
        selected.discard("api")
    return selected
