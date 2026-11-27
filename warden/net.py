"""The only outbound network client in Warden: pinned host, no redirects, no proxies, bounded reads.

Every request Warden makes (LLM providers, Cloudflare) goes through `request()`. Unlike
`urllib.request.urlopen` it:

  * refuses every scheme but https; http is allowed only to a loopback host (local Ollama/vLLM),
  * refuses any host that is not in the caller's `allowed_hosts` pin,
  * never follows a redirect, so an `Authorization` header can never be replayed to another host,
  * ignores HTTP_PROXY/HTTPS_PROXY/ALL_PROXY and has no file:, ftp: or data: handlers,
  * always verifies the certificate chain and the hostname,
  * reads at most `max_bytes` of the body.

The pin is what makes "the API key only ever reaches the provider's own domain" true: the host is
fixed by configuration at startup, checked again on every call, and TLS binds it to the certificate.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import urllib.parse
from dataclasses import dataclass

DEFAULT_MAX_BYTES = 8 * 1024 * 1024
_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_LOOPBACK_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


class NetError(Exception):
    """A request was refused, or failed. `permanent` means retrying cannot help."""

    def __init__(self, message: str, permanent: bool = False):
        super().__init__(message)
        self.permanent = permanent


@dataclass
class Response:
    status: int
    reason: str
    headers: dict[str, str]
    body: bytes

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def text(self, limit: int | None = None) -> str:
        raw = self.body[:limit] if limit else self.body
        return raw.decode("utf-8", "replace")

    def json(self) -> dict:
        if not self.body.strip():
            return {}
        try:
            val = json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NetError(f"response was not JSON: {exc}") from None
        if not isinstance(val, dict):
            raise NetError(f"response was not a JSON object but {type(val).__name__}")
        return val


def is_loopback(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if h in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    return bool(host) and len(host) <= 253 and host.isascii() and bool(_HOSTNAME_RE.match(host))


def check_url(url: str, allowed_hosts: set[str] | None = None) -> tuple[str, str, int, str]:
    """Validate a URL against Warden's transport policy -> (scheme, host, port, path+query).

    `allowed_hosts` pins the host; None means "check the shape only" (used when loading config,
    where the host itself is what we are about to pin). Raises ValueError.
    """
    if not url or not isinstance(url, str) or url.strip() != url:
        raise ValueError(f"invalid URL {url!r}")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise ValueError(f"invalid URL {url!r}: {exc}") from None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"URL {url!r} must use https (got scheme {scheme or 'none'!r})")
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        raise ValueError(f"URL {url!r} must not contain credentials")
    if parts.fragment:
        raise ValueError(f"URL {url!r} must not contain a fragment")
    try:
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError as exc:  # non-numeric or out-of-range port
        raise ValueError(f"invalid URL {url!r}: {exc}") from None
    if not _valid_host(host):
        raise ValueError(f"URL {url!r} has no usable host name")
    if scheme == "http" and not is_loopback(host):
        raise ValueError(
            f"URL {url!r} uses plain http; that is only allowed for a loopback host "
            f"(localhost/127.0.0.1/::1). Use https for {host!r}."
        )
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        raise ValueError(f"host {host!r} is not the configured endpoint ({', '.join(sorted(allowed_hosts)) or 'none'})")
    port = port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return scheme, host, port, path


_tls_context: ssl.SSLContext | None = None


def tls_context() -> ssl.SSLContext:
    global _tls_context
    if _tls_context is None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        _tls_context = ctx
    return _tls_context


def request(
    method: str,
    url: str,
    *,
    allowed_hosts: set[str],
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = 30,
    max_bytes: int = DEFAULT_MAX_BYTES,
    follow_same_host: int = 0,
) -> Response:
    """Make one request to a pinned host. Raises NetError.

    Redirects are NOT followed by default: that is what stops an `Authorization` header being
    replayed to another host. `follow_same_host` allows that many hops, and only to a URL that
    still passes the same pin (used for plain public downloads, never for an authenticated call).
    """
    origin = None
    for _ in range(max(0, follow_same_host)):
        resp = _request_once(method, url, allowed_hosts, headers, body, timeout, max_bytes)
        if not 300 <= resp.status < 400 or not resp.header("location"):
            return resp
        if origin is None:
            origin = check_url(url, allowed_hosts)[:3]
        url = urllib.parse.urljoin(url, resp.header("location"))
        try:
            hop = check_url(url, allowed_hosts)[:3]
        except ValueError as exc:
            raise NetError(f"refused redirect: {exc}", permanent=True) from None
        if hop != origin:  # same host is not enough: no downgrade to http, no other port
            raise NetError(f"refused redirect from {origin} to {hop}", permanent=True)
    return _request_once(method, url, allowed_hosts, headers, body, timeout, max_bytes)


def _request_once(
    method: str,
    url: str,
    allowed_hosts: set[str],
    headers: dict[str, str] | None,
    body: bytes | None,
    timeout: int,
    max_bytes: int,
) -> Response:
    try:
        scheme, host, port, path = check_url(url, allowed_hosts)
    except ValueError as exc:
        raise NetError(str(exc), permanent=True) from None

    hdrs = {k: v for k, v in (headers or {}).items()}
    hdrs.setdefault("Accept", "application/json")
    hdrs.setdefault("Connection", "close")
    if body is not None:
        hdrs.setdefault("Content-Length", str(len(body)))
    for k, v in hdrs.items():
        if not isinstance(k, str) or not re.match(r"^[A-Za-z0-9-]+$", k):
            raise NetError(f"illegal header name {k!r}", permanent=True)
        if not isinstance(v, str) or "\n" in v or "\r" in v or "\x00" in v:
            raise NetError(f"illegal value for header {k!r}", permanent=True)

    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout, context=tls_context())
    else:
        # Plain http is only for loopback, and "localhost" is just a name: an edited /etc/hosts
        # could point it anywhere. Resolve it, insist on loopback, and connect to that address.
        try:
            addrs = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        except socket.gaierror as exc:
            raise NetError(f"cannot resolve {host}: {exc}") from None
        if not addrs or not all(ipaddress.ip_address(a.split("%")[0]).is_loopback for a in addrs):
            raise NetError(f"{host} resolves to {sorted(addrs)}, not only loopback; refusing plain http", permanent=True)
        hdrs.setdefault("Host", host if port == 80 else f"{host}:{port}")
        conn = http.client.HTTPConnection(sorted(addrs)[0], port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise NetError(f"response from {host} exceeded {max_bytes} bytes")
        return Response(
            status=resp.status,
            reason=resp.reason or "",
            headers={k.lower(): v for k, v in resp.getheaders()},
            body=raw,
        )
    except ssl.SSLCertVerificationError as exc:
        raise NetError(f"certificate verification failed for {host}: {exc}", permanent=True) from None
    except ssl.SSLError as exc:
        raise NetError(f"TLS error talking to {host}: {exc}") from None
    except socket.gaierror as exc:
        raise NetError(f"cannot resolve {host}: {exc}") from None
    except (http.client.HTTPException, TimeoutError, OSError) as exc:
        raise NetError(f"{type(exc).__name__} talking to {host}: {exc}") from None
    finally:
        try:
            conn.close()
        except OSError:
            pass
