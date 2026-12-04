# vulnscan

A black-box vulnerability scanner for websites **you own**. Point it at a URL and it
reports the issues that actually get exploited on small business sites: missing
email authentication, absent HSTS/CSP, exposed backups and dotfiles, leaked keys in
the JavaScript bundle, undocumented API endpoints, missing CSRF/origin checks, and
endpoints that will happily send a message with no throttling.

It is deliberately boring: Python standard library only, no install step, no
concurrency, a hard request budget, and a refusal to run without an explicit
ownership acknowledgement.

```
$ ./vulnscan audit https://example.com --acknowledge-ownership

vulnscan  black-box review for sites you own
target   https://example.com
profile  standard   requests 187/300   21.4s

findings  critical 0  high 1  medium 3  low 5  info 2

MEDIUM   NO-RATELIMIT  No throttling observed on message-like endpoint /api/send-code.php
         ...
```

## Why it exists

Most "security scanners" either cost money and probe for thousands of CVEs you will
never have, or they are a checklist nobody reads. This one encodes the checks that
found real problems on an actual site: an unauthenticated endpoint with no rate
limit, a phone validator that accepted trailing newlines, a registration flow that
rejected its own `www` origin, and a DMARC record set to `p=none`.

## Install / run

No dependencies, no build:

```bash
git clone https://github.com/beav0team/vulnscan
cd vulnscan
./vulnscan audit https://your-site.example --acknowledge-ownership
```

Or install it as a command:

```bash
uv tool install .
vulnscan audit https://your-site.example --acknowledge-ownership
```

Python 3.11 or newer.

## Usage

```
vulnscan audit TARGET [options]

  --acknowledge-ownership   required; confirms you own or may test the target
  --profile safe|standard|deep
                            safe: GET only, no API probing
                            standard (default): invalid-payload API probes
                            deep: larger burst, more thorough
  --max-requests N          hard cap on requests (default 300)
  --delay SECONDS           pause between requests (default 0.1)
  --timeout SECONDS         per-request timeout (default 10)
  --workers N               parallel GET workers for file probes (default 4)
  --endpoint PATH           probe an extra API path (repeatable)
  --field NAME              extra request field for validation probes (repeatable)
  --only / --skip           comma-separated check names
  --json PATH               write machine-readable results
  --md PATH                 write a Markdown report
  --fail-on SEVERITY        exit 1 at or above this severity (default high)
```

`vulnscan checks` lists the available checks:

| Check | What it looks at |
|---|---|
| `headers` | HSTS, CSP, XCTO, frame protection, referrer policy, cookies, banners, CORS |
| `redirects` | plain HTTP serving content instead of redirecting |
| `tls` | protocol versions, certificate validity, name coverage, expiry |
| `dns` | SPF, DMARC, DKIM selectors, CAA, MX, NS, subdomain inventory, dangling CNAMEs |
| `exposure` | `.env`, `.git`, backups, SQL dumps, phpinfo, directory listings |
| `bundle` | hardcoded keys and tokens, API endpoint discovery, public source maps |
| `api` | method matrix, JSON/form handling, Origin policy, error verbosity, body caps, validation, rate limiting |

## Safety model

This is a scanner, not an exploitation framework. It is built so that a mistake
costs you a few HTTP requests:

- **Ownership gate.** No `--acknowledge-ownership`, no scan.
- **Hard budget.** Default 300 requests, then it stops and reports what it has.
  No concurrency, a delay between requests.
- **No successful payloads.** Every API probe sends data that must be rejected —
  empty objects, wrong types, an empty string. It never submits a value that
  could create an account, send a message, or change a record.
- **Destructive paths skipped.** Endpoints whose name suggests deletion, payment,
  cancellation, or logout are never probed.
- **No exploitation.** It does not attempt SQL injection, XSS, or auth bypass. It
  reports *observable behaviour* (a missing throttle, an accepted content type, a
  leaked stack trace) and leaves exploitation to a human with authorisation.

The rate-limit check is deliberately conservative: it measures the
*validation-rejection* path. A clean result there is evidence, not proof, that the
sending path is unthrottled — the report says so explicitly.

## Reading the output

Severity follows impact, not checklist order:

- **critical** — a live secret that grants infrastructure access (private key,
  Stripe live secret) published in client-side code.
- **high** — mail spoofing with no enforcement, plain HTTP serving content,
  exposed database dump or archive, missing origin checks on a state-changing
  endpoint, dangling CNAME.
- **medium** — a control that exists but underperforms: `~all` SPF, `p=none`
  DMARC, no throttling on a message endpoint, public source maps, directory
  listing, verbose errors.
- **low** — hardening gaps with no demonstrated path: missing HSTS on an already
  redirecting site, banner headers, weak CSP, missing CAA.
- **info** — context worth knowing, not a defect.

A clean report is not a security guarantee. This tool sees what an anonymous
visitor sees; it cannot see your server configuration, your database, or your
source code.

## License

MIT.
