"""Pure-stdlib loopback Chromium DevTools Protocol (CDP) HTTP + RFC-6455 WebSocket client."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import struct
import time
from typing import Any
from urllib.parse import urlsplit

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_FRAME_BYTES = 16 * 1024 * 1024


class CdpError(RuntimeError):
    """Raised when loopback CDP communication fails or times out."""


def _assert_loopback_ws(ws_url: str) -> tuple[str, int, str]:
    parsed = urlsplit((ws_url or "").strip())
    if parsed.scheme.lower() != "ws":
        raise CdpError(f"Unsupported CDP WebSocket scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise CdpError(f"Refusing non-loopback CDP host: {host!r}")
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return ("127.0.0.1" if host in ("localhost", "127.0.0.1") else "::1"), int(port), path


def fetch_json_targets(port: int, *, host: str = "127.0.0.1", timeout_s: float = 3.0) -> list[dict[str, Any]]:
    if host not in ("127.0.0.1", "localhost"):
        raise CdpError("Refusing non-loopback /json HTTP request")
    conn = http.client.HTTPConnection(host, int(port), timeout=timeout_s)
    try:
        conn.request("GET", "/json/list")
        resp = conn.getresponse()
        body = resp.read(_MAX_FRAME_BYTES)
        if resp.status != 200:
            raise CdpError(f"CDP /json/list returned HTTP {resp.status}")
        data = json.loads(body.decode("utf-8", errors="replace"))
        return data if isinstance(data, list) else []
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise CdpError(f"CDP target query failed: {exc}") from exc
    finally:
        conn.close()


def fetch_version_info(port: int, *, host: str = "127.0.0.1", timeout_s: float = 3.0) -> dict[str, Any]:
    if host not in ("127.0.0.1", "localhost"):
        raise CdpError("Refusing non-loopback /json/version request")
    conn = http.client.HTTPConnection(host, int(port), timeout=timeout_s)
    try:
        conn.request("GET", "/json/version")
        resp = conn.getresponse()
        body = resp.read(_MAX_FRAME_BYTES)
        if resp.status != 200:
            raise CdpError(f"CDP /json/version returned HTTP {resp.status}")
        data = json.loads(body.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise CdpError(f"CDP version query failed: {exc}") from exc
    finally:
        conn.close()


def create_page_target(port: int, *, host: str = "127.0.0.1", timeout_s: float = 3.0) -> dict[str, Any]:
    if host not in ("127.0.0.1", "localhost"):
        raise CdpError("Refusing non-loopback /json/new request")
    for method in ("PUT", "GET"):
        conn = http.client.HTTPConnection(host, int(port), timeout=timeout_s)
        try:
            conn.request(method, "/json/new?about:blank")
            resp = conn.getresponse()
            body = resp.read(_MAX_FRAME_BYTES)
            if resp.status == 200:
                data = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(data, dict) and data.get("webSocketDebuggerUrl"):
                    return data
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            conn.close()
    targets = fetch_json_targets(port, host=host, timeout_s=timeout_s)
    for t in targets:
        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
            return t
    raise CdpError("No CDP page target available")


class CdpWebSocketClient:
    """Minimal RFC-6455 loopback client tailored for Chrome/Edge DevTools JSON-RPC."""

    def __init__(self, ws_url: str, *, timeout_s: float = 10.0) -> None:
        host, port, path = _assert_loopback_ws(ws_url)
        self.ws_url = ws_url
        self._sock = socket.create_connection((host, port), timeout=timeout_s)
        self._sock.settimeout(timeout_s)
        self._buf = bytearray()
        self._next_id = 1
        self._closed = False
        self._handshake(host, port, path)

    def _handshake(self, host: str, port: int, path: str) -> None:
        key_bytes = os.urandom(16)
        sec_key = base64.b64encode(key_bytes).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((sec_key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
        ).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {sec_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(req.encode("ascii"))
        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise CdpError("EOF during CDP WebSocket handshake")
            self._buf.extend(chunk)
            if len(self._buf) > 65536:
                raise CdpError("Oversized CDP WebSocket handshake response")
        idx = self._buf.index(b"\r\n\r\n")
        header_raw = bytes(self._buf[:idx]).decode("latin-1")
        del self._buf[: idx + 4]
        lines = header_raw.split("\r\n")
        if not lines or "101" not in lines[0]:
            raise CdpError(f"CDP WebSocket handshake rejected: {lines[0] if lines else ''}")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept", "") != expected_accept:
            raise CdpError("Invalid Sec-WebSocket-Accept from CDP endpoint")

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise CdpError("CDP WebSocket connection closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed:
            raise CdpError("CDP WebSocket already closed")
        mask = os.urandom(4)
        length = len(payload)
        head = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            head.append(0x80 | length)
        elif length < 65536:
            head.append(0x80 | 126)
            head.extend(struct.pack("!H", length))
        else:
            head.append(0x80 | 127)
            head.extend(struct.pack("!Q", length))
        head.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(head) + masked)

    def _read_message(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            if length > _MAX_FRAME_BYTES:
                raise CdpError(f"CDP frame exceeded limit ({length} bytes)")
            mask_key = self._recv_exact(4) if masked else b""
            data = self._recv_exact(length) if length else b""
            if masked:
                data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                self.close()
                raise CdpError("CDP target closed WebSocket")
            if opcode == 0x9:
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x2, 0x0):
                fragments.append(data)
                if fin:
                    return b"".join(fragments).decode("utf-8", errors="replace")

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 10.0,
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        msg = json.dumps({"id": req_id, "method": method, "params": params or {}}, separators=(",", ":"))
        old_to = self._sock.gettimeout()
        self._sock.settimeout(timeout_s)
        deadline = time.monotonic() + timeout_s
        try:
            self._send_frame(0x1, msg.encode("utf-8"))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CdpError(f"CDP call {method!r} timed out")
                self._sock.settimeout(remaining)
                raw = self._read_message()
                obj = json.loads(raw)
                if not isinstance(obj, dict) or obj.get("id") != req_id:
                    continue
                if "error" in obj and obj["error"]:
                    err = obj["error"]
                    detail = err.get("message") if isinstance(err, dict) else str(err)
                    raise CdpError(f"CDP {method} failed: {detail}")
                res = obj.get("result")
                return res if isinstance(res, dict) else {}
        except (OSError, json.JSONDecodeError) as exc:
            raise CdpError(f"CDP communication error in {method!r}: {exc}") from exc
        finally:
            try:
                self._sock.settimeout(old_to)
            except OSError:
                pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass
