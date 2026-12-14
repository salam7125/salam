"""scanner — Clean IP candidate discovery and TLS/SNI origin verification.

Supports:
1. Community Clean IP feeds (with in-memory cache and Iranian ISP tags)
2. Randomized sampling across Cloudflare Anycast IPv4 CIDR ranges
3. Custom IP / IP:port / CIDR parsing
4. Concurrent TCP+TLS+SNI+HTTP `/healthz` checks to verify an ingress IP
   actually routes back to this origin server.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import ssl
import time

import httpx

DEFAULT_CIDRS: tuple[str, ...] = (
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "162.159.0.0/16",
    "188.114.96.0/20",
    "141.101.64.0/18",
    "198.41.128.0/17",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "108.162.192.0/18",
)

COMMUNITY_FEEDS: tuple[str, ...] = (
    "https://raw.githubusercontent.com/vfarid/cf-clean-ips/main/list.txt",
)

_FEED_TTL = 600.0
_feed_cache: dict[str, tuple[float, list[dict]]] = {}


def _is_valid_public_ipv4(raw: str) -> str | None:
    try:
        addr = ipaddress.IPv4Address(raw.strip())
    except ipaddress.AddressValueError:
        return None
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_link_local
        or addr.is_unspecified
    ):
        return None
    return str(addr)


def _sample_cidr(cidr_text: str, limit: int) -> list[str]:
    try:
        net = ipaddress.IPv4Network(cidr_text.strip(), strict=False)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError):
        return []
    if net.is_private or net.is_loopback or net.is_multicast or net.is_reserved:
        return []
    total = net.num_addresses
    if total <= 2:
        ip_str = _is_valid_public_ipv4(str(net.network_address))
        return [ip_str] if ip_str else []

    start = int(net.network_address) + 1
    end = int(net.broadcast_address) - 1
    span = end - start + 1
    take = min(limit, span)
    picked: list[str] = []
    seen: set[int] = set()
    attempts = 0
    while len(picked) < take and attempts < take * 4:
        attempts += 1
        val = random.randint(start, end)
        if val in seen:
            continue
        seen.add(val)
        ip_str = _is_valid_public_ipv4(str(ipaddress.IPv4Address(val)))
        if ip_str:
            picked.append(ip_str)
    return picked


def parse_ip_or_cidr_lines(raw_text: str, max_ips: int = 100) -> list[dict]:
    """Parse plain IPs, `IP:port`, `IP operator`, or CIDRs into candidate dicts."""
    max_ips = max(1, min(100, int(max_ips)))
    results: list[dict] = []
    seen: set[str] = set()

    for line in (raw_text or "").splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        parts = cleaned.replace(",", " ").split()
        head = parts[0]
        operator = parts[1].upper()[:16] if len(parts) > 1 else ""

        if "/" in head:
            for ip in _sample_cidr(head, max(1, min(16, max_ips - len(results)))):
                if ip not in seen:
                    seen.add(ip)
                    results.append({"ip": ip, "operator": operator, "source": "cidr"})
                if len(results) >= max_ips:
                    return results
            continue

        host_part = head.split(":", 1)[0]
        ip = _is_valid_public_ipv4(host_part)
        if ip and ip not in seen:
            seen.add(ip)
            results.append({"ip": ip, "operator": operator, "source": "list"})
        if len(results) >= max_ips:
            return results

    return results


def sample_default_cidrs(count: int = 30) -> list[dict]:
    """Sample unique public IPs evenly across Cloudflare Anycast IPv4 ranges."""
    count = max(1, min(100, int(count)))
    per_cidr = max(2, (count // len(DEFAULT_CIDRS)) + 2)
    pool: list[str] = []
    seen: set[str] = set()
    cidrs = list(DEFAULT_CIDRS)
    random.shuffle(cidrs)
    for cidr in cidrs:
        for ip in _sample_cidr(cidr, per_cidr):
            if ip not in seen:
                seen.add(ip)
                pool.append(ip)
    random.shuffle(pool)
    return [{"ip": ip, "operator": "CF", "source": "cidr"} for ip in pool[:count]]


async def _fetch_community_feed() -> list[dict]:
    now = time.monotonic()
    cached = _feed_cache.get("community")
    if cached and (now - cached[0]) < _FEED_TTL:
        return list(cached[1])

    parsed: list[dict] = []
    for url in COMMUNITY_FEEDS:
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=6.0) as client:
                resp = await client.get(url, headers={"User-Agent": "Mozilla/5.0"})
            if resp.status_code == 200 and resp.text:
                items = parse_ip_or_cidr_lines(resp.text, max_ips=100)
                for item in items:
                    item["source"] = "community"
                if items:
                    parsed = items
                    break
        except Exception:
            continue

    if parsed:
        _feed_cache["community"] = (now, parsed)
    return list(parsed)


async def get_candidates(
    source: str = "community",
    operator: str = "ALL",
    count: int = 30,
    custom_text: str = "",
) -> list[dict]:
    """Return up to 100 clean IP candidates from community, CIDR, or custom input."""
    src = (source or "community").strip().lower()
    op = (operator or "ALL").strip().upper()
    count = max(1, min(100, int(count or 30)))

    if src == "custom":
        return parse_ip_or_cidr_lines(custom_text, max_ips=count)

    if src == "community":
        items = await _fetch_community_feed()
        if items:
            if op and op != "ALL":
                filtered = [x for x in items if op in x.get("operator", "").upper()]
                if filtered:
                    items = filtered
            random.shuffle(items)
            return items[:count]

    return sample_default_cidrs(count=count)


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def test_single_ip(
    ip: str,
    *,
    host: str,
    sni: str,
    port: int = 443,
    timeout_s: float = 2.5,
    operator: str = "",
    source: str = "",
) -> dict:
    """Open TCP+TLS(SNI) to candidate IP and probe GET /healthz with Host header."""
    started = time.monotonic()
    writer: asyncio.StreamWriter | None = None
    try:
        ctx = _ssl_context()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, int(port), ssl=ctx, server_hostname=sni),
            timeout=timeout_s,
        )
        req = (
            f"GET /healthz HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"Accept: application/json\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        raw = await asyncio.wait_for(reader.read(1024), timeout=timeout_s)
        latency_ms = max(1, int((time.monotonic() - started) * 1000))

        status = 0
        first_line = raw.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
        parts = first_line.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])

        verified_origin = status == 200 and b'"status"' in raw
        return {
            "ip": ip,
            "ok": status > 0,
            "verified_origin": verified_origin,
            "latency_ms": latency_ms,
            "status": status,
            "operator": operator,
            "source": source,
            "error": "",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ip": ip,
            "ok": False,
            "verified_origin": False,
            "latency_ms": None,
            "status": 0,
            "operator": operator,
            "source": source,
            "error": type(exc).__name__,
        }
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def scan_ips(
    candidates: list[dict],
    *,
    host: str,
    sni: str,
    port: int = 443,
    timeout_s: float = 2.5,
    concurrency: int = 16,
) -> list[dict]:
    """Concurrently verify a batch of candidate IPs and sort by health and latency."""
    sem = asyncio.Semaphore(max(1, min(32, int(concurrency))))

    async def _worker(item: dict) -> dict:
        async with sem:
            return await test_single_ip(
                item["ip"],
                host=host,
                sni=sni,
                port=port,
                timeout_s=timeout_s,
                operator=item.get("operator", ""),
                source=item.get("source", ""),
            )

    results = await asyncio.gather(*(_worker(c) for c in candidates))
    results.sort(
        key=lambda r: (
            not r["ok"],
            not r["verified_origin"],
            r["latency_ms"] if r["latency_ms"] is not None else 99999,
        )
    )
    return list(results)
