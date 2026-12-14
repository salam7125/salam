"""Neko — application entry point.

The HTTP surface is deliberately boring: a small public site, an
authenticated console under /api, and two opaque paths that clients talk
to. Nothing here announces what the relay is for; the only nouns the
outside world sees are "endpoint", "group" and "channel".
"""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.exceptions import HTTPException as StarletteHTTPException

import adminbot
import core
import decoy
import duplex
import scanner
import views
from core import (
    AUTH,
    CONFIG,
    DEFAULT_LISTEN_PORT,
    DEFAULT_RATE_LIMIT,
    DEFAULT_TLS_PROFILE,
    DEFAULT_TRANSPORT,
    ENDPOINTS,
    ENDPOINTS_LOCK,
    GROUPS,
    GROUPS_LOCK,
    MAX_PORT,
    MIN_PORT,
    SESSION_COOKIE,
    STEALTH,
    TLS_PROFILES,
    activity_logs,
    attach_group,
    client_ip,
    connections,
    create_endpoint,
    create_group,
    delete_endpoint,
    delete_group,
    descriptor_body,
    ensure_default_endpoint,
    error_logs,
    fmt_bytes,
    hash_password,
    hourly_traffic,
    is_allowed,
    is_expired,
    load_state,
    log,
    note_activity,
    now_local,
    parse_rate,
    parse_size,
    peers_for,
    public_host,
    save_state,
    schedule_save,
    share_uri_for,
    share_uris_for,
    stats,
    uptime,
    verify_password,
)
from edge import realtime_tunnel

STARTED_AT = datetime.now().isoformat()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await load_state()
    await adminbot.start()
    log.info("listening on :%s", CONFIG["port"])
    try:
        yield
    finally:
        await save_state()
        await adminbot.stop()


app = FastAPI(
    title="Edge Service",
    version="2.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("x-content-type-options", "nosniff")
    response.headers.setdefault("referrer-policy", "no-referrer")
    return response


# ── Auth dependency ──────────────────────────────────────────────────────────
async def require_auth(request: Request) -> str:
    token = request.cookies.get(SESSION_COOKIE)
    if not await core.session_valid(token):
        raise HTTPException(status_code=401, detail="unauthorized")
    return token


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "")


def _set_session_cookie(response: Response, token: str, request: Request) -> None:
    forwarded = (request.headers.get("x-forwarded-proto") or "").lower()
    secure = forwarded == "https" or request.url.scheme == "https"
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=CONFIG["session_ttl"],
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )


# ── Public site ──────────────────────────────────────────────────────────────
@app.get("/")
async def home(request: Request):
    return await decoy.serve_decoy(request, STEALTH.get("decoy_url", ""), status_code=200)


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return PlainTextResponse("User-agent: *\nAllow: /\n")


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)


@app.get("/healthz")
@app.get("/health")
async def health():
    return {"status": "ok", "uptime": uptime()}


@app.get("/api/status")
async def status(request: Request):
    if STEALTH.get("hide_public_status", True):
        if not await core.session_valid(request.cookies.get(SESSION_COOKIE)):
            raise HTTPException(status_code=404, detail="not found")
    return {
        "service": "edge",
        "version": "2.0",
        "started_at": STARTED_AT,
        "uptime": uptime(),
        "sessions": len(connections),
    }


# ── Descriptors ─────────────────────────────────────────────────────────────
@app.get("/e/{token}", response_class=PlainTextResponse)
async def endpoint_descriptor(token: str, request: Request):
    async with ENDPOINTS_LOCK:
        record = ENDPOINTS.get(token)
    if record is None or not is_allowed(record):
        raise HTTPException(status_code=404, detail="not found")
    body = descriptor_body(share_uris_for(record, token, public_host(request)))
    return PlainTextResponse(
        body,
        headers={
            "cache-control": "no-store",
            "profile-update-interval": "12",
        },
    )


def _find_group(handle: str) -> tuple[str, dict] | None:
    for group_id, group in GROUPS.items():
        if group.get("handle") == handle:
            return group_id, group
    return None


@app.get("/g/{handle}", response_class=PlainTextResponse)
async def group_descriptor(handle: str, request: Request):
    async with GROUPS_LOCK:
        found = _find_group(handle)
    if found is None:
        raise HTTPException(status_code=404, detail="not found")
    _, group = found

    if group.get("password_hash"):
        matches, _ = verify_password(request.query_params.get("pw", ""), group["password_hash"])
        if not matches:
            raise HTTPException(status_code=403, detail="wrong password")

    host = public_host(request)
    async with ENDPOINTS_LOCK:
        uris: list[str] = []
        for token in group.get("endpoint_ids", []):
            record = ENDPOINTS.get(token)
            if record is not None and is_allowed(record):
                uris.extend(share_uris_for(record, token, host))
    return PlainTextResponse(
        descriptor_body(uris),
        headers={
            "cache-control": "no-store",
            "profile-update-interval": "12",
        },
    )


@app.get("/s/{handle}", response_class=HTMLResponse)
async def group_page(handle: str, request: Request):
    async with GROUPS_LOCK:
        found = _find_group(handle)
    if found is None:
        return decoy.stealth_404(request)
    return HTMLResponse(views.group_page_html(handle))


@app.get("/api/public/group/{handle}")
async def group_payload(handle: str, request: Request):
    async with GROUPS_LOCK:
        found = _find_group(handle)
    if found is None:
        raise HTTPException(status_code=404, detail="not found")
    _, group = found

    if group.get("password_hash"):
        matches, _ = verify_password(request.query_params.get("pw", ""), group["password_hash"])
        if not matches:
            return JSONResponse({"locked": True, "name": group.get("name", "")})

    host = public_host(request)
    async with ENDPOINTS_LOCK:
        snapshot = dict(ENDPOINTS)

    channels = []
    live = 0
    for token in group.get("endpoint_ids", []):
        record = snapshot.get(token)
        if record is None:
            continue
        count = sum(1 for c in connections.values() if c.get("token") == token)
        live += count
        channels.append({
            "uuid": token,
            "label": record.get("label", ""),
            "active": is_allowed(record),
            "transport": record.get("transport", DEFAULT_TRANSPORT),
            "used_bytes": record.get("used_bytes", 0),
            "used_fmt": fmt_bytes(record.get("used_bytes", 0)),
            "limit_bytes": record.get("limit_bytes", 0),
            "limit_fmt": "∞" if not record.get("limit_bytes") else fmt_bytes(record["limit_bytes"]),
            "expires_at": record.get("expires_at"),
            "share_uri": share_uri_for(record, token, host),
            "feed_url": f"https://{host}/e/{token}",
            "connections": count,
            "ip_limit": record.get("ip_limit", 0),
            "rate_limit_bytes": record.get("rate_limit_bytes", 0),
        })

    return {
        "locked": False,
        "name": group.get("name", ""),
        "desc": group.get("desc", ""),
        "feed_url": f"https://{host}/g/{handle}",
        "active_connections": live,
        "total_used_fmt": fmt_bytes(sum(c["used_bytes"] for c in channels)),
        "links": channels,
    }


# ── Session API ─────────────────────────────────────────────────────────────
@app.post("/api/session")
async def open_session(request: Request):
    ip = client_ip(request)
    if core.login_blocked(ip):
        raise HTTPException(status_code=429, detail="too many attempts")

    try:
        body = await request.json()
    except Exception:
        body = {}
    password = str((body or {}).get("password", ""))

    matches, rehash = verify_password(password, AUTH["password_hash"])
    if not matches:
        core.note_login_failure(ip)
        note_activity("auth", f"تلاش ورود ناموفق از {ip}", "err")
        raise HTTPException(status_code=401, detail="رمز عبور اشتباه است")

    core.clear_login_failures(ip)
    if rehash:
        AUTH["password_hash"] = hash_password(password)
        await save_state()

    token = await core.create_session()
    note_activity("auth", f"ورود موفق به کنسول از {ip}", "ok")
    response = JSONResponse({"ok": True})
    _set_session_cookie(response, token, request)
    return response


@app.get("/api/session")
async def read_session(request: Request):
    return {"authenticated": await core.session_valid(request.cookies.get(SESSION_COOKIE))}


@app.delete("/api/session")
async def close_session(request: Request):
    await core.drop_session(request.cookies.get(SESSION_COOKIE))
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@app.post("/api/account/password")
async def change_password(request: Request, session=Depends(require_auth)):
    body = await request.json()
    matches, _ = verify_password(str(body.get("current_password", "")), AUTH["password_hash"])
    if not matches:
        raise HTTPException(status_code=400, detail="رمز فعلی اشتباه است")
    new_password = str(body.get("new_password", ""))
    if len(new_password) < 4:
        raise HTTPException(status_code=400, detail="رمز جدید باید حداقل ۴ کاراکتر باشد")

    AUTH["password_hash"] = hash_password(new_password)
    async with core.SESSIONS_LOCK:
        core.SESSIONS.clear()
        core.SESSIONS[session] = time.time() + CONFIG["session_ttl"]
    await save_state()
    note_activity("auth", "رمز عبور کنسول تغییر کرد", "ok")
    return {"ok": True}


@app.get("/api/stealth")
async def read_stealth(_=Depends(require_auth)):
    return dict(STEALTH)


@app.patch("/api/stealth")
async def write_stealth(request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    old_decoy = STEALTH.get("decoy_url", "")
    updated = await core.update_stealth(body)
    if updated.get("decoy_url", "") != old_decoy:
        decoy.clear_decoy_cache()
    note_activity("auth", "تنظیمات ضد فیلتر و استتار بروزرسانی شد", "ok")
    return updated


@app.get("/api/scanner/candidates")
async def scanner_candidates(
    request: Request,
    source: str = "community",
    operator: str = "ALL",
    count: int = 30,
    _=Depends(require_auth),
):
    candidates = await scanner.get_candidates(source=source, operator=operator, count=count)
    host = STEALTH.get("default_host") or public_host(request)
    sni = STEALTH.get("default_sni") or host
    return {"candidates": candidates, "host": host, "sni": sni}


@app.post("/api/scanner/run")
async def scanner_run(request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    raw_ips = body.get("ips")
    if isinstance(raw_ips, list) and raw_ips:
        candidates = scanner.parse_ip_or_cidr_lines("\n".join(str(x) for x in raw_ips), max_ips=100)
    else:
        candidates = await scanner.get_candidates(
            source=str(body.get("source") or "community"),
            operator=str(body.get("operator") or "ALL"),
            count=int(body.get("count") or 30),
            custom_text=str(body.get("custom_text") or ""),
        )
    target_host = str(body.get("host") or "").strip() or STEALTH.get("default_host") or public_host(request)
    target_sni = str(body.get("sni") or "").strip() or STEALTH.get("default_sni") or target_host
    try:
        port = max(1, min(65535, int(body.get("port") or 443)))
    except (TypeError, ValueError):
        port = 443
    try:
        timeout_ms = max(500, min(10_000, int(body.get("timeout_ms") or 2500)))
    except (TypeError, ValueError):
        timeout_ms = 2500

    results = await scanner.scan_ips(
        candidates,
        host=target_host,
        sni=target_sni,
        port=port,
        timeout_s=timeout_ms / 1000.0,
    )
    return {
        "results": results,
        "tested": len(results),
        "working": sum(1 for r in results if r["ok"]),
        "verified": sum(1 for r in results if r["verified_origin"]),
        "host": target_host,
        "sni": target_sni,
    }


@app.post("/api/scanner/apply")
async def scanner_apply(request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    ip = str(body.get("ip") or "").strip()[:200]
    mode = str(body.get("mode") or "default").strip().lower()
    patch: dict = {}
    pool = list(STEALTH.get("clean_ips") or [])

    if "multi_ip_sub" in body:
        patch["multi_ip_sub"] = bool(body["multi_ip_sub"])

    if ip:
        if mode in ("default", "both"):
            patch["default_address"] = ip
        if mode in ("pool", "both"):
            if ip not in pool:
                pool.append(ip)
            patch["clean_ips"] = pool
        elif mode == "remove":
            patch["clean_ips"] = [x for x in pool if x != ip]
            if STEALTH.get("default_address") == ip:
                patch["default_address"] = ""

    updated = await core.update_stealth(patch) if patch else dict(STEALTH)
    if ip and mode != "remove":
        note_activity("link", f"IP تمیز {ip} اعمال شد ({mode})", "ok")
    return updated


# ── Stats / activity / connections ──────────────────────────────────────────
@app.get("/api/stats")
async def read_stats(_=Depends(require_auth)):
    async with ENDPOINTS_LOCK:
        snapshot = dict(ENDPOINTS)
    return {
        "active_connections": len(connections),
        "total_traffic_mb": round(stats["total_bytes"] / (1024 ** 2), 2),
        "total_requests": stats["total_requests"],
        "total_errors": stats["total_errors"],
        "uptime": uptime(),
        "timestamp": now_local().isoformat(),
        "hourly": dict(hourly_traffic),
        "recent_errors": list(error_logs)[-10:],
        "links_count": len(snapshot),
        "active_links": sum(1 for r in snapshot.values() if is_allowed(r)),
        "expired_links": sum(1 for r in snapshot.values() if is_expired(r)),
        "groups_count": len(GROUPS),
    }


@app.get("/api/activity")
async def read_activity(_=Depends(require_auth)):
    return {"logs": list(activity_logs)[-150:]}


@app.get("/api/connections")
async def read_connections(_=Depends(require_auth)):
    """Live peers, one row per address, with the sessions and bytes behind it."""
    async with ENDPOINTS_LOCK:
        snapshot = dict(ENDPOINTS)

    grouped: dict[str, dict] = {}
    for record in connections.values():
        ip = record.get("ip") or "نامشخص"
        channel = snapshot.get(record.get("token"))
        label = channel.get("label") if channel else "نامشخص"
        bucket = grouped.get(ip)
        if bucket is None:
            bucket = {
                "ip": ip,
                "sessions": 0,
                "bytes": 0,
                "labels": set(),
                "transports": set(),
                "connected_at": record.get("connected_at"),
                "last_connected_at": record.get("connected_at"),
            }
            grouped[ip] = bucket
        bucket["sessions"] += 1
        bucket["bytes"] += record.get("bytes", 0)
        bucket["labels"].add(label)
        bucket["transports"].add(record.get("transport", DEFAULT_TRANSPORT))
        stamp = record.get("connected_at")
        if stamp:
            if not bucket["connected_at"] or stamp < bucket["connected_at"]:
                bucket["connected_at"] = stamp
            if not bucket["last_connected_at"] or stamp > bucket["last_connected_at"]:
                bucket["last_connected_at"] = stamp

    rows = []
    for ip, bucket in grouped.items():
        transports = sorted(bucket["transports"])
        rows.append({
            "ip": ip,
            "sessions": bucket["sessions"],
            "labels": sorted(bucket["labels"]),
            "label": " · ".join(sorted(bucket["labels"])) or "نامشخص",
            "transports": transports,
            "transport": transports[0] if transports else DEFAULT_TRANSPORT,
            "bytes": bucket["bytes"],
            "bytes_fmt": fmt_bytes(bucket["bytes"]),
            "connected_at": bucket["connected_at"],
            "last_connected_at": bucket["last_connected_at"],
        })
    rows.sort(key=lambda row: row.get("last_connected_at") or "", reverse=True)

    return {"connections": rows, "count": len(rows), "raw_count": len(connections)}


# ── Links (the console's word for a channel) ───────────────────────────────
def _form_fields(body: dict) -> dict:
    """Translate the console's form payload into create_endpoint() kwargs."""
    options: dict = {}
    if "label" in body:
        options["label"] = body.get("label") or "کانال جدید"
    if "note" in body:
        options["note"] = body.get("note") or ""
    if "limit_value" in body:
        try:
            value = float(body.get("limit_value") or 0)
        except (TypeError, ValueError):
            value = 0.0
        options["limit_bytes"] = 0 if value <= 0 else parse_size(value, body.get("limit_unit") or "GB")
    if "expires_days" in body:
        try:
            days = int(body.get("expires_days") or 0)
        except (TypeError, ValueError):
            days = 0
        options["expires_at"] = (
            (datetime.now() + timedelta(days=days)).isoformat() if days > 0 else None
        )
    if "transport" in body:
        options["transport"] = body.get("transport") or DEFAULT_TRANSPORT
    if "tls_profile" in body:
        options["tls_profile"] = body.get("tls_profile") or DEFAULT_TLS_PROFILE
    if "alpn" in body:
        options["alpn"] = body.get("alpn") or ""
    if "address" in body:
        options["address"] = str(body.get("address") or "").strip()[:200]
    if "sni" in body:
        options["sni"] = str(body.get("sni") or "").strip()[:200]
    if "host" in body:
        options["host"] = str(body.get("host") or "").strip()[:200]
    if "port" in body:
        try:
            port = int(body.get("port") or DEFAULT_LISTEN_PORT)
        except (TypeError, ValueError):
            port = DEFAULT_LISTEN_PORT
        options["port"] = port if MIN_PORT <= port <= MAX_PORT else DEFAULT_LISTEN_PORT
    if "ip_limit" in body:
        try:
            options["ip_limit"] = max(0, int(body.get("ip_limit") or 0))
        except (TypeError, ValueError):
            options["ip_limit"] = 0
    if "rate_limit_value" in body:
        try:
            value = float(body.get("rate_limit_value") or 0)
        except (TypeError, ValueError):
            value = 0.0
        options["rate_limit_bytes"] = 0 if value <= 0 else parse_rate(
            value, body.get("rate_limit_unit") or "MBIT"
        )
    if "group_id" in body:
        options["group_id"] = body.get("group_id") or None
    return options


@app.post("/api/links")
async def create_link(request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    options = _form_fields(body)
    options.setdefault("rate_limit_bytes", DEFAULT_RATE_LIMIT)
    token, record = await create_endpoint(**options)
    host = public_host(request)
    return {
        "uuid": token,
        **record,
        "expired": False,
        "share_uri": share_uri_for(record, token, host),
        "feed_url": f"https://{host}/e/{token}",
    }


@app.get("/api/links")
async def list_links(request: Request, _=Depends(require_auth)):
    host = public_host(request)
    async with ENDPOINTS_LOCK:
        snapshot = dict(ENDPOINTS)
    rows = []
    for token, record in snapshot.items():
        rows.append({
            "uuid": token,
            **record,
            "transport": record.get("transport", DEFAULT_TRANSPORT),
            "expired": is_expired(record),
            "share_uri": share_uri_for(record, token, host),
            "feed_url": f"https://{host}/e/{token}",
            "connected_ips": len(peers_for(token)),
        })
    rows.sort(key=lambda row: row.get("created_at") or "", reverse=True)
    return {"links": rows}


@app.patch("/api/links/{token}")
async def update_link(token: str, request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    regroup = "__unchanged__"
    async with ENDPOINTS_LOCK:
        record = ENDPOINTS.get(token)
        if record is None:
            raise HTTPException(status_code=404, detail="link not found")
        label = record.get("label", token)
        regroup = body.get("group_id", "__unchanged__")

        if "active" in body:
            record["active"] = bool(body["active"])
            note_activity(
                "link",
                f"کانال «{label}» {'فعال' if record['active'] else 'غیرفعال'} شد",
                "ok" if record["active"] else "warn",
            )
        if "label" in body:
            record["label"] = str(body["label"])[:60]
        if "note" in body:
            record["note"] = str(body["note"])[:200]
        if body.get("reset_usage"):
            record["used_bytes"] = 0
            note_activity("link", f"مصرف کانال «{label}» ریست شد", "info")
        if "limit_value" in body:
            try:
                value = float(body.get("limit_value") or 0)
            except (TypeError, ValueError):
                value = 0.0
            record["limit_bytes"] = 0 if value <= 0 else parse_size(
                value, body.get("limit_unit") or "GB"
            )
        if "expires_days" in body:
            try:
                days = int(body.get("expires_days") or 0)
            except (TypeError, ValueError):
                days = 0
            record["expires_at"] = (
                (datetime.now() + timedelta(days=days)).isoformat() if days > 0 else None
            )
        if "tls_profile" in body:
            candidate = str(body.get("tls_profile") or DEFAULT_TLS_PROFILE).strip().lower()
            record["tls_profile"] = candidate if candidate in TLS_PROFILES else DEFAULT_TLS_PROFILE
        if "alpn" in body:
            record["alpn"] = str(body.get("alpn") or "").strip()[:100]
        if "address" in body:
            record["address"] = str(body.get("address") or "").strip()[:200]
        if "sni" in body:
            record["sni"] = str(body.get("sni") or "").strip()[:200]
        if "host" in body:
            record["host"] = str(body.get("host") or "").strip()[:200]
        if "port" in body:
            try:
                port = int(body.get("port") or DEFAULT_LISTEN_PORT)
            except (TypeError, ValueError):
                port = DEFAULT_LISTEN_PORT
            record["port"] = port if MIN_PORT <= port <= MAX_PORT else DEFAULT_LISTEN_PORT
        if "ip_limit" in body:
            try:
                record["ip_limit"] = max(0, int(body.get("ip_limit") or 0))
            except (TypeError, ValueError):
                record["ip_limit"] = 0
        if "rate_limit_value" in body:
            try:
                value = float(body.get("rate_limit_value") or 0)
            except (TypeError, ValueError):
                value = 0.0
            record["rate_limit_bytes"] = 0 if value <= 0 else parse_rate(
                value, body.get("rate_limit_unit") or "MBIT"
            )
            from ratelimit import reset_bucket
            reset_bucket(token)

    if regroup != "__unchanged__":
        await attach_group(token, regroup or None)

    schedule_save()
    return {"ok": True}


@app.delete("/api/links/{token}")
async def remove_link(token: str, _=Depends(require_auth)):
    label = await delete_endpoint(token)
    if label is None:
        raise HTTPException(status_code=404, detail="link not found")
    return {"ok": True, "deleted": token}


@app.get("/api/export/all", response_class=PlainTextResponse)
async def export_all(request: Request, _=Depends(require_auth)):
    host = public_host(request)
    async with ENDPOINTS_LOCK:
        uris: list[str] = []
        for token, record in ENDPOINTS.items():
            if is_allowed(record):
                uris.extend(share_uris_for(record, token, host))
    return PlainTextResponse(descriptor_body(uris), headers={"cache-control": "no-store"})


# ── Groups ──────────────────────────────────────────────────────────────────
def _group_view(group_id: str, group: dict, snapshot: dict, host: str) -> dict:
    ids = group.get("endpoint_ids", [])
    used = sum(int(snapshot[i].get("used_bytes", 0) or 0) for i in ids if i in snapshot)
    handle = group.get("handle", "")
    return {
        "group_id": group_id,
        **group,
        "password_hash": None,
        "has_password": group.get("password_hash") is not None,
        "endpoints_count": len(ids),
        "active_count": sum(1 for i in ids if is_allowed(snapshot.get(i))),
        "total_used_bytes": used,
        "total_used_fmt": fmt_bytes(used),
        "public_url": f"https://{host}/s/{handle}",
        "feed_url": f"https://{host}/g/{handle}",
    }


@app.post("/api/groups")
async def make_group(request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    group_id, group = await create_group(
        name=body.get("name") or "گروه جدید",
        desc=body.get("desc") or "",
        password=body.get("password") or "",
    )
    host = public_host(request)
    return {
        "group_id": group_id,
        **group,
        "public_url": f"https://{host}/s/{group['handle']}",
        "feed_url": f"https://{host}/g/{group['handle']}",
    }


@app.get("/api/groups")
async def list_groups(request: Request, _=Depends(require_auth)):
    host = public_host(request)
    async with GROUPS_LOCK:
        groups = dict(GROUPS)
    async with ENDPOINTS_LOCK:
        snapshot = dict(ENDPOINTS)
    rows = [_group_view(gid, group, snapshot, host) for gid, group in groups.items()]
    rows.sort(key=lambda row: row.get("created_at") or "", reverse=True)
    return {"groups": rows}


@app.patch("/api/groups/{group_id}")
async def update_group(group_id: str, request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    wanted: list[str] | None = None
    async with GROUPS_LOCK:
        group = GROUPS.get(group_id)
        if group is None:
            raise HTTPException(status_code=404, detail="group not found")
        if "name" in body:
            group["name"] = str(body["name"])[:60]
        if "desc" in body:
            group["desc"] = str(body["desc"])[:200]
        if "password" in body:
            password = str(body["password"]).strip()
            group["password_hash"] = hash_password(password) if password else None
        if "endpoint_ids" in body:
            wanted = [str(item) for item in (body.get("endpoint_ids") or [])]
            group["endpoint_ids"] = wanted

    if wanted is not None:
        async with ENDPOINTS_LOCK:
            for token, record in ENDPOINTS.items():
                if token in wanted:
                    record["group_id"] = group_id
                elif record.get("group_id") == group_id:
                    record["group_id"] = None
        schedule_save()
    return {"ok": True}


@app.delete("/api/groups/{group_id}")
async def remove_group(group_id: str, _=Depends(require_auth)):
    name = await delete_group(group_id)
    if name is None:
        raise HTTPException(status_code=404, detail="group not found")
    return {"ok": True, "deleted": group_id}


@app.post("/api/groups/{group_id}/links")
async def assign_link(group_id: str, request: Request, _=Depends(require_auth)):
    body = await request.json() or {}
    token = str(body.get("link_id", ""))
    action = str(body.get("action", "add"))
    if group_id not in GROUPS:
        raise HTTPException(status_code=404, detail="group not found")
    if not await attach_group(token, group_id if action == "add" else None):
        raise HTTPException(status_code=404, detail="link not found")
    return {"ok": True}


# ── Dynamic Stealth Routing (WS, XHTTP, Panel & Decoy Fallback) ─────────────
def _match_prefix(path: str, prefix: str) -> str | None:
    if path.startswith(prefix + "/"):
        return path[len(prefix) + 1:]
    return None


@app.websocket("/{full_path:path}")
async def dynamic_websocket_route(websocket: WebSocket, full_path: str):
    path = "/" + full_path.strip("/")
    prefixes = [STEALTH.get("ws_prefix", "/api/v1/sync")]
    if STEALTH.get("allow_legacy_paths", True) and "/rt" not in prefixes:
        prefixes.append("/rt")

    token: str | None = None
    for prefix in prefixes:
        rest = _match_prefix(path, prefix)
        if rest and "/" not in rest:
            token = rest
            break

    if not token:
        try:
            await websocket.close(code=1008)
        except Exception:
            pass
        return
    await realtime_tunnel(websocket, token)


@app.api_route("/{full_path:path}", methods=["GET", "POST", "HEAD"])
async def dynamic_http_dispatch(full_path: str, request: Request):
    path = "/" + full_path.strip("/")
    panel_path = STEALTH.get("panel_path", "/console")

    # 1. Secret admin panel & login routes
    if request.method in ("GET", "HEAD"):
        if path == panel_path:
            if not await core.session_valid(request.cookies.get(SESSION_COOKIE)):
                return RedirectResponse(url=f"{panel_path}/login")
            await ensure_default_endpoint()
            return HTMLResponse(views.dashboard_page_html(panel_path))
        if path == f"{panel_path}/login" or (panel_path == "/console" and path == "/auth"):
            if await core.session_valid(request.cookies.get(SESSION_COOKIE)):
                return RedirectResponse(url=panel_path)
            return HTMLResponse(views.login_page_html(panel_path))

    # 2. XHTTP / Duplex transport routes
    xhttp_prefixes = [STEALTH.get("xhttp_prefix", "/api/v2/stream")]
    if STEALTH.get("allow_legacy_paths", True) and "/du" not in xhttp_prefixes:
        xhttp_prefixes.append("/du")

    for prefix in xhttp_prefixes:
        rest = _match_prefix(path, prefix)
        if rest is None:
            continue
        parts = [p for p in rest.split("/") if p]
        if request.method == "GET" and len(parts) == 3:
            return await duplex.handle_downlink(parts[0], parts[1], parts[2], request)
        if request.method == "POST":
            if len(parts) == 4:
                try:
                    seq = int(parts[3])
                except ValueError:
                    break
                return await duplex.handle_packet_upload(parts[0], parts[1], parts[2], seq, request)
            if len(parts) == 3:
                return await duplex.handle_stream_upload(parts[0], parts[1], parts[2], request)
            if len(parts) == 2:
                return await duplex.handle_stream_one(parts[0], parts[1], request)

    # 3. Unknown / probe paths fall through to decoy camouflage
    return await decoy.serve_decoy(request, STEALTH.get("decoy_url", ""), status_code=404)


# ── Errors ──────────────────────────────────────────────────────────────────
@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 404 and not request.url.path.startswith("/api/"):
        return decoy.stealth_404(request)
    return JSONResponse(
        {"detail": exc.detail},
        status_code=exc.status_code,
        headers=getattr(exc, "headers", None),
    )


if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=CONFIG["port"],
        log_config=None,
        access_log=False,
        server_header=False,
    )
