"""edge — the WebSocket transport.

One accepted upgrade carries exactly one stream: the first frame names the
destination, every later frame is piped in both directions. The socket is
the same shape a chat or collaboration app uses, which is the point — there
is nothing here that distinguishes it from ordinary application traffic.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import secrets
import uuid

from fastapi import WebSocket, WebSocketDisconnect

from core import (
    ENDPOINTS,
    ENDPOINTS_LOCK,
    STEALTH,
    UpstreamDenied,
    charge,
    connections,
    has_session_room,
    ip_allowed,
    is_allowed,
    log,
    note_activity,
    note_error,
    open_upstream,
    register_session,
    release_session,
    schedule_save,
    stats,
)
from ratelimit import throttle

# Write-ahead window: only drain when the transport buffer grows past this.
BUFFER = 256 * 1024
# A client that opens a socket and says nothing is not a client.
HANDSHAKE_TIMEOUT = 15.0


def _peer_ip(websocket: WebSocket) -> str:
    forwarded = websocket.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real = websocket.headers.get("x-real-ip")
    if real:
        return real.strip()
    return getattr(websocket.client, "host", None) or "unknown"


def parse_header(chunk: bytes, expected_token: str | None = None) -> tuple[int, str, int, bytes]:
    """Split the first frame into (command, destination, port, payload)."""
    if len(chunk) < 24:
        raise ValueError("short header")
    if chunk[0] != 0:
        raise ValueError("unsupported frame version")
    frame_uuid = str(uuid.UUID(bytes=chunk[1:17])).lower()
    if expected_token and STEALTH.get("strict_probe_defense", True):
        if not hmac.compare_digest(frame_uuid, expected_token.strip().lower()):
            raise ValueError("credential mismatch")

    pos = 17          # version (1) + account id (16)
    extra = chunk[pos]
    pos += 1 + extra  # extension block
    if pos + 4 > len(chunk):
        raise ValueError("truncated header")
    command = chunk[pos]
    pos += 1
    port = int.from_bytes(chunk[pos:pos + 2], "big")
    pos += 2
    kind = chunk[pos]
    pos += 1

    if kind == 1:
        if pos + 4 > len(chunk):
            raise ValueError("truncated ipv4")
        address = ".".join(str(octet) for octet in chunk[pos:pos + 4])
        pos += 4
    elif kind == 2:
        if pos + 1 > len(chunk):
            raise ValueError("truncated domain length")
        length = chunk[pos]
        pos += 1
        if pos + length > len(chunk):
            raise ValueError("truncated domain")
        address = chunk[pos:pos + length].decode("utf-8", errors="ignore")
        pos += length
    elif kind == 3:
        if pos + 16 > len(chunk):
            raise ValueError("truncated ipv6")
        raw = chunk[pos:pos + 16]
        pos += 16
        address = ":".join(f"{raw[i]:02x}{raw[i + 1]:02x}" for i in range(0, 16, 2))
    else:
        raise ValueError(f"bad address kind: {kind}")

    return command, address, port, chunk[pos:]


def _extract_early_data(websocket: WebSocket) -> bytes | None:
    """Decode optional 0-RTT early data carried in Sec-WebSocket-Protocol."""
    raw = (websocket.headers.get("sec-websocket-protocol") or "").strip()
    if not raw:
        return None
    for candidate in raw.split(","):
        token = candidate.strip()
        if not token:
            continue
        normalized = token.replace("-", "+").replace("_", "/")
        pad = (-len(normalized)) % 4
        if pad:
            normalized += "=" * pad
        try:
            decoded = base64.b64decode(normalized, validate=True)
        except Exception:
            continue
        if len(decoded) >= 24 and decoded[0] == 0:
            return decoded
    return None


async def _uplink(websocket: WebSocket, writer: asyncio.StreamWriter, conn_id: str, token: str) -> None:
    """Client frames -> destination socket."""
    try:
        while True:
            message = await websocket.receive()
            if message["type"] == "websocket.disconnect":
                break
            data = message.get("bytes") or (message.get("text") or "").encode()
            if not data:
                continue
            if not await charge(token, len(data)):
                await websocket.close(code=1000)
                break
            await throttle(token, len(data))
            stats["total_requests"] += 1
            record = connections.get(conn_id)
            if record is not None:
                record["bytes"] += len(data)
            writer.write(data)
            if writer.transport.get_write_buffer_size() > BUFFER:
                await writer.drain()
    except (WebSocketDisconnect, asyncio.CancelledError, RuntimeError):
        pass
    except Exception as exc:  # noqa: BLE001 - a broken peer must not kill the task group
        log.debug("uplink stopped: %s", exc)
    finally:
        try:
            writer.write_eof()
        except Exception:
            pass


async def _downlink(websocket: WebSocket, reader: asyncio.StreamReader, conn_id: str, token: str) -> None:
    """Destination socket -> client frames."""
    first = True
    try:
        while True:
            data = await reader.read(BUFFER)
            if not data:
                break
            if not await charge(token, len(data)):
                await websocket.close(code=1000)
                break
            await throttle(token, len(data))
            record = connections.get(conn_id)
            if record is not None:
                record["bytes"] += len(data)
            # The protocol wants a two-byte response header ahead of the body.
            payload = (b"\x00\x00" + data) if first else data
            first = False
            await websocket.send_bytes(payload)
    except (asyncio.CancelledError, RuntimeError):
        pass
    except Exception as exc:  # noqa: BLE001
        log.debug("downlink stopped: %s", exc)


def _record_bytes(conn_id: str, size: int) -> None:
    record = connections.get(conn_id)
    if record is not None:
        record["bytes"] += size


async def realtime_tunnel(websocket: WebSocket, token: str) -> None:
    async with ENDPOINTS_LOCK:
        record = ENDPOINTS.get(token)

    if not is_allowed(record):
        await _safe_close(websocket, 1008)
        return

    if not has_session_room(token):
        await _safe_close(websocket, 1013)
        return

    peer = _peer_ip(websocket)
    if not ip_allowed(record, token, peer):
        note_activity("connection", f"اتصال {peer} رد شد (محدودیت تعداد آی‌پی)", "warn")
        await _safe_close(websocket, 1013)
        return

    await websocket.accept()

    conn_id = secrets.token_urlsafe(6)
    register_session(conn_id, token, peer, "edge-ws")
    schedule_save()

    writer: asyncio.StreamWriter | None = None
    try:
        first_frame = _extract_early_data(websocket)
        if not first_frame:
            message = await asyncio.wait_for(websocket.receive(), timeout=HANDSHAKE_TIMEOUT)
            if message["type"] == "websocket.disconnect":
                return
            first_frame = message.get("bytes") or (message.get("text") or "").encode()
        if not first_frame:
            return

        _, address, port, payload = parse_header(first_frame, expected_token=token)

        if not await charge(token, len(first_frame)):
            await websocket.close(code=1000)
            return

        stats["total_requests"] += 1
        _record_bytes(conn_id, len(first_frame))

        reader, writer = await open_upstream(address, port)
        if payload:
            writer.write(payload)
            await writer.drain()

        tasks = {
            asyncio.create_task(_uplink(websocket, writer, conn_id, token)),
            asyncio.create_task(_downlink(websocket, reader, conn_id, token)),
        }
        _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        schedule_save()

    except (WebSocketDisconnect, asyncio.CancelledError):
        pass
    except UpstreamDenied as exc:
        note_error(f"destination refused: {exc}")
        await _safe_close(websocket, 1011)
    except asyncio.TimeoutError:
        note_error("handshake timeout")
        await _safe_close(websocket, 1000)
    except ValueError as exc:
        note_error(f"bad frame: {exc}")
        await _safe_close(websocket, 1000)
    except Exception as exc:  # noqa: BLE001
        note_error(str(exc))
        log.debug("tunnel error: %s", exc)
        await _safe_close(websocket, 1011)
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        release_session(conn_id)


async def _safe_close(websocket: WebSocket, code: int) -> None:
    try:
        await websocket.close(code=code)
    except (RuntimeError, WebSocketDisconnect):
        pass
