"""Core primitives: request budget, HTTP client, DoH resolver, TLS probes."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36 vulnscan/0.1 (owner-authorized review)"
)

MAX_BODY = 2_000_000

PUBLIC_SUFFIX_2 = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "ne.jp",
    "com.br", "com.mx", "com.tr", "com.cn", "com.hk", "com.sg", "com.my",
    "co.za", "co.in", "co.nz", "co.kr", "com.ar", "com.co", "com.pe",
}


class BudgetExhausted(RuntimeError):
    """Raised when the request budget is spent; checks should stop cleanly."""


class Budget:
    def __init__(self, max_requests: int = 300, delay: float = 0.1) -> None:
        self.max_requests = max_requests
        self.delay = delay
        self.used = 0
        import threading

        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            if self.used >= self.max_requests:
                raise BudgetExhausted(
                    f"request budget of {self.max_requests} exhausted"
                )
            self.used += 1
            delay = self.delay
        if delay > 0:
            time.sleep(delay)

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.used)


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed: float
    set_cookies: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.set_cookies is None:
            self.set_cookies = []

    def header(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name.lower(), default)

    @property
    def text(self) -> str:
        return self.body[:MAX_BODY].decode("utf-8", "replace")

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()

    @property
    def size(self) -> int:
        return len(self.body)

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8", "replace"))
        except Exception:
            return None


class Target:
    def __init__(self, url: str, host: str, port: int, scheme: str, domain: str):
        self.url = url
        self.host = host
        self.port = port
        self.scheme = scheme
        self.domain = domain

    @classmethod
    def parse(cls, raw: str) -> "Target":
        raw = raw.strip()
        if "://" not in raw:
            raw = "https://" + raw
        u = urllib.parse.urlsplit(raw)
        if u.scheme not in ("http", "https"):
            raise ValueError(f"unsupported scheme: {u.scheme}")
        if not u.hostname:
            raise ValueError(f"could not parse host from {raw!r}")
        host = u.hostname
        port = u.port or (443 if u.scheme == "https" else 80)
        return cls(
            url=f"{u.scheme}://{u.netloc}",
            host=host,
            port=port,
            scheme=u.scheme,
            domain=derive_domain(host),
        )

    @property
    def is_ip(self) -> bool:
        try:
            socket.inet_pton(socket.AF_INET, self.host)
            return True
        except OSError:
            pass
        try:
            socket.inet_pton(socket.AF_INET6, self.host)
            return True
        except OSError:
            return False


def derive_domain(host: str) -> str:
    """Best-effort registrable domain (handles a few common two-part suffixes)."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in PUBLIC_SUFFIX_2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class Client:
    def __init__(
        self,
        target: Target,
        budget: Budget,
        timeout: float = 10.0,
        ua: str = DEFAULT_UA,
        verify_tls: bool = True,
    ) -> None:
        self.target = target
        self.budget = budget
        self.timeout = timeout
        self.ua = ua
        self.verify_tls = verify_tls
        self._pool: list[tuple[tuple[str, int, str], object]] = []
        import threading

        self._lock = threading.Lock()

    def _acquire(self, host: str, port: int, scheme: str, timeout: float):
        key = (host, port, scheme)
        with self._lock:
            for index, (k, conn) in enumerate(self._pool):
                if k == key:
                    self._pool.pop(index)
                    return conn
        return self._connect(host, port, scheme, timeout)

    def _release(self, key: tuple[str, int, str], conn) -> None:
        with self._lock:
            if len(self._pool) < 8:
                self._pool.append((key, conn))
                return
        conn.close()

    def close(self) -> None:
        with self._lock:
            pooled, self._pool = self._pool, []
        for _, conn in pooled:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    def _connect(self, host: str, port: int, scheme: str, timeout: float):
        if scheme == "https":
            ctx = ssl.create_default_context()
            if not self.verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(
                host, port, timeout=timeout, context=ctx
            )
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        scheme: str | None = None,
        host: str | None = None,
        port: int | None = None,
        timeout: float | None = None,
    ) -> Response:
        scheme = scheme or self.target.scheme
        host = host or self.target.host
        port = port or (443 if scheme == "https" else 80)
        if not path.startswith("/"):
            path = "/" + path

        self.budget.take()
        hdrs = {
            "User-Agent": self.ua,
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.8",
        }
        if headers:
            hdrs.update(headers)

        key = (host, port, scheme)
        last_error: Exception | None = None
        for attempt in (1, 2):
            conn = self._acquire(host, port, scheme, timeout or self.timeout)
            started = time.time()
            try:
                conn.request(method, path, body=body, headers=hdrs)
                raw = conn.getresponse()
                data = raw.read(MAX_BODY)
                resp = Response(
                    url=f"{scheme}://{host}{path}",
                    status=raw.status,
                    headers={k.lower(): v for k, v in raw.getheaders()},
                    body=data,
                    elapsed=time.time() - started,
                    set_cookies=[v for k, v in raw.getheaders() if k.lower() == "set-cookie"],
                )
                if getattr(raw, "will_close", False):
                    conn.close()
                else:
                    self._release(key, conn)
                return resp
            except (
                http.client.RemoteDisconnected,
                http.client.CannotSendRequest,
                http.client.BadStatusLine,
                BrokenPipeError,
                ConnectionResetError,
            ) as exc:
                last_error = exc
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
                if attempt == 2:
                    raise
        raise last_error or RuntimeError("request failed")

    def get(self, path: str, **kw) -> Response:
        return self.request("GET", path, **kw)

    def head(self, path: str, **kw) -> Response:
        return self.request("HEAD", path, **kw)

    def post(
        self,
        path: str,
        body: bytes,
        headers: dict[str, str] | None = None,
        **kw,
    ) -> Response:
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        return self.request("POST", path, headers=hdrs, body=body, **kw)

    def post_json(self, path: str, obj, headers: dict[str, str] | None = None, **kw) -> Response:
        body = json.dumps(obj).encode()
        return self.post(path, body, headers=headers, **kw)


class Resolver:
    """DNS-over-HTTPS resolver (no dnspython dependency)."""

    ENDPOINTS = (
        ("https://dns.google/resolve", "application/dns-json"),
        ("https://cloudflare-dns.com/dns-query", "application/dns-json"),
    )

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = timeout
        self.cache: dict[tuple[str, str], dict | None] = {}

    def prefetch(self, queries, workers: int = 8) -> None:
        """Warm the cache concurrently. DNS is not the target, so this is safe."""
        from concurrent.futures import ThreadPoolExecutor

        pending = [(n, t) for n, t in queries if (n.lower(), t.upper()) not in self.cache]
        if not pending:
            return
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(lambda q: self.query(*q), pending))

    def query(self, name: str, rtype: str = "A") -> dict | None:
        key = (name.lower(), rtype.upper())
        if key in self.cache:
            return self.cache[key]
        result = None
        for base, accept in self.ENDPOINTS:
            url = f"{base}?name={urllib.parse.quote(name)}&type={rtype.upper()}"
            req = urllib.request.Request(url, headers={"Accept": accept})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    result = json.load(resp)
                break
            except Exception:
                continue
        self.cache[key] = result
        return result

    def answers(self, name: str, rtype: str = "A") -> list[str]:
        data = self.query(name, rtype)
        if not data:
            return []
        return [a.get("data", "") for a in data.get("Answer", []) if a.get("data")]

    def exists(self, name: str) -> bool:
        data = self.query(name, "A")
        if not data:
            return False
        if data.get("Status") == 0 and (data.get("Answer") or []):
            return True
        return bool(data.get("Status") == 0)

    def status(self, name: str) -> int | None:
        data = self.query(name, "A")
        return None if data is None else int(data.get("Status", -1))


def tls_versions(host: str, port: int = 443, timeout: float = 4.0) -> dict[str, bool]:
    out: dict[str, bool] = {}
    for label, version in (
        ("1.0", ssl.TLSVersion.TLSv1),
        ("1.1", ssl.TLSVersion.TLSv1_1),
        ("1.2", ssl.TLSVersion.TLSv1_2),
        ("1.3", ssl.TLSVersion.TLSv1_3),
    ):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            out[label] = False
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    out[label] = True
        except Exception:
            out[label] = False
    return out


def tls_certificate(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    """Return certificate facts. Falls back to unverified parsing when invalid."""
    info: dict = {"valid": False, "error": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                info["valid"] = True
                info["subject"] = dict(x[0] for x in cert.get("subject", ()))
                info["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
                info["not_before"] = cert.get("notBefore")
                info["not_after"] = cert.get("notAfter")
                info["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                info["version"] = ss.version()
                cipher = ss.cipher()
                info["cipher"] = cipher[0] if cipher else None
                return info
    except ssl.SSLCertVerificationError as exc:
        info["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        info["error"] = str(exc)
        return info

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(pem)
            path = fh.name
        cert = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        info["subject"] = dict(x[0] for x in cert.get("subject", ()))
        info["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
        info["not_after"] = cert.get("notAfter")
        info["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    except Exception:
        pass
    return info
