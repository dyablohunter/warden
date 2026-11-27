"""Reverse-proxy / CDN awareness (Cloudflare by default) and optional bans at the Cloudflare edge.

Behind Cloudflare, every visitor reaches the origin from a Cloudflare address. So:
  * Cloudflare addresses must never be banned (that would cut off legitimate visitors) and are exempt
    from the per-source nftables limits (many users share them);
  * banning an attacker's real IP in nftables does nothing for proxied traffic — it has to be blocked at
    the edge (Cloudflare IP Access Rules API), which Warden does when CLOUDFLARE_API_TOKEN is set;
  * if access logs show Cloudflare IPs instead of real clients, real-IP logging is misconfigured.
Works the same when only some sites (or none) are behind Cloudflare: decisions are per address.
"""
from __future__ import annotations

import functools
import ipaddress
import json
import logging
import re
import time

from warden import net

log = logging.getLogger("warden.proxies")

# https://www.cloudflare.com/ips/ — refreshed weekly at runtime; this is the fallback
CLOUDFLARE_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CLOUDFLARE_V6 = ["2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"]
CF_HOST = "www.cloudflare.com"
CF_URLS = (f"https://{CF_HOST}/ips-v4", f"https://{CF_HOST}/ips-v6")
REFRESH_EVERY = 7 * 86400
# A downloaded list must stay within these prefix sizes. Cloudflare's broadest published ranges are
# a /13 (v4) and a /29 (v6); anything broader would make huge swathes of the internet unbannable.
MIN_PREFIX = {4: 8, 6: 19}
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def parse_ranges(text: str) -> list[str]:
    out = []
    for line in text.split():
        try:
            out.append(str(ipaddress.ip_network(line.strip(), strict=False)))
        except ValueError:
            continue
    return out


def too_broad(cidr: str) -> bool:
    """True if a CIDR covers more of the internet than any real CDN range would."""
    try:
        n = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return True
    return n.prefixlen < MIN_PREFIX[n.version]


class Proxies:
    """TRUSTED_PROXIES entries: 'cloudflare' and/or CIDRs (your own load balancers)."""

    def __init__(self, entries: list[str], db=None):
        self.db = db
        self.cloudflare = any(e.lower() == "cloudflare" for e in entries)
        self.custom = [e for e in entries if e.lower() != "cloudflare"]
        self.nets: list[tuple[str, object]] = []
        self.load()

    def load(self) -> None:
        cf = CLOUDFLARE_V4 + CLOUDFLARE_V6
        if self.db is not None:
            try:
                cached = json.loads(self.db.kv_get("proxies.cloudflare") or "{}")
                if len(cached.get("ranges", [])) >= 10:
                    cf = cached["ranges"]
            except json.JSONDecodeError:
                pass
        nets = [("cloudflare", ipaddress.ip_network(c)) for c in cf] if self.cloudflare else []
        for c in self.custom:
            try:
                nets.append(("trusted-proxy", ipaddress.ip_network(c, strict=False)))
            except ValueError:
                log.warning("ignoring invalid TRUSTED_PROXIES entry %r", c)
        self.nets = nets
        self.match.cache_clear()

    @functools.lru_cache(maxsize=65536)
    def match(self, ip: str) -> str | None:
        """-> provider name if `ip` belongs to a trusted proxy/CDN, else None."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for name, net in self.nets:
            if a.version == net.version and a in net:
                return name
        return None

    def cidrs(self) -> list[str]:
        return [str(n) for _, n in self.nets]

    def refresh(self, force: bool = False) -> str:
        """Re-download Cloudflare's published ranges at most weekly. Best effort; keeps the last good list."""
        if not self.cloudflare or self.db is None:
            return "skipped"
        try:
            last = json.loads(self.db.kv_get("proxies.cloudflare") or "{}").get("ts", 0)
        except json.JSONDecodeError:
            last = 0
        if not force and time.time() - last < REFRESH_EVERY:
            return "fresh"
        ranges: list[str] = []
        dropped = 0
        try:
            for url in CF_URLS:
                # these URLs answer 200 directly; follow_same_host only covers cloudflare.com
                # later moving the list behind a redirect. It can never leave the pinned host,
                # and this request carries no credentials.
                r = net.request(
                    "GET", url, allowed_hosts={CF_HOST}, timeout=15, max_bytes=256 * 1024,
                    headers={"User-Agent": "warden-agent", "Accept": "text/plain"},
                    follow_same_host=2,
                )
                if r.status != 200:
                    return f"refresh failed: HTTP {r.status} from {url}"
                for cidr in parse_ranges(r.text()):
                    if too_broad(cidr):
                        dropped += 1
                    else:
                        ranges.append(cidr)
        except net.NetError as exc:
            return f"refresh failed: {exc}"
        if dropped:
            log.warning("ignored %d implausibly broad range(s) in Cloudflare's published list", dropped)
        if len(ranges) < 10:
            return "refresh returned too few ranges; keeping the current list"
        self.db.kv_set("proxies.cloudflare", json.dumps({"ts": time.time(), "ranges": ranges}))
        self.load()
        return f"refreshed: {len(ranges)} Cloudflare ranges"


class CloudflareEdge:
    """Block single IPs at Cloudflare via IP Access Rules (account- or zone-scoped)."""

    HOST = "api.cloudflare.com"
    API = f"https://{HOST}/client/v4"

    def __init__(self, token: str = "", account_id: str = "", zone_id: str = ""):
        self.token = token
        self.scope = ""
        # the ids go into the URL path, so only [A-Za-z0-9_-] is accepted; an account id wins
        # over a zone id, but a malformed account id must not hide a valid zone id
        for kind, ident in (("accounts", account_id), ("zones", zone_id)):
            if not ident:
                continue
            if _RULE_ID_RE.match(ident):
                self.scope = f"{kind}/{ident}"
                break
            log.error("ignoring malformed Cloudflare %s id %r", kind[:-1], ident[:32])

    @property
    def enabled(self) -> bool:
        return bool(self.token and self.scope)

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        """Always returns a dict; never raises. 'success' is False on any failure."""
        try:
            r = net.request(
                method, f"{self.API}/{self.scope}/firewall/access_rules/rules{path}",
                allowed_hosts={self.HOST}, timeout=15, max_bytes=1024 * 1024,
                headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
                body=json.dumps(body).encode() if body is not None else None,
            )
        except net.NetError as exc:
            return {"success": False, "errors": [{"message": str(exc)}]}
        try:
            data = r.json()
        except net.NetError as exc:
            data = {"errors": [{"message": str(exc)}]}
        if r.status >= 300:
            return {**data, "success": False, "http": r.status}
        return data

    def block(self, ip: str, note: str) -> tuple[bool, str]:
        """-> (ok, rule_id or error)."""
        if not self.enabled:
            return False, "Cloudflare edge bans not configured"
        target = "ip6" if ":" in ip else "ip"
        res = self._call("POST", "", {"mode": "block", "configuration": {"target": target, "value": ip}, "notes": f"warden: {note}"[:500]})
        rule_id = (res.get("result") or {}).get("id") if isinstance(res.get("result"), dict) else None
        if res.get("success") and isinstance(rule_id, str) and _RULE_ID_RE.match(rule_id):
            return True, rule_id
        return False, json.dumps(res.get("errors") or res)[:300]

    def unblock(self, rule_id: str) -> tuple[bool, str]:
        if not self.enabled:
            return False, "not configured"
        if not _RULE_ID_RE.match(rule_id or ""):
            # cannot name a real rule, so there is nothing left to delete; let the caller forget it
            return True, f"malformed rule id {str(rule_id)[:40]!r}"
        res = self._call("DELETE", f"/{rule_id}")
        return bool(res.get("success")) or res.get("http") == 404, json.dumps(res.get("errors") or "")[:300]
