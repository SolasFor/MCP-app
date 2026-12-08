"""Isolated Chromium (Edge/Chrome) CDP session manager with Job-Object lifecycle & strict URL guard."""
from __future__ import annotations

import atexit
import base64
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from .cdp_client import CdpError, CdpWebSocketClient, create_page_target, fetch_version_info
except ImportError:
    from cdp_client import CdpError, CdpWebSocketClient, create_page_target, fetch_version_info

_PROFILE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
_SESSION_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
_SCOPE_RE = re.compile(r"^(?:ui:)?[0-9a-f]{64}$")
_MAX_TEXT_CHARS = 16000
_MAX_LINKS = 100
_MAX_SCREENSHOT_BYTES = 2 * 1024 * 1024
_HARD_MAX_SESSIONS = 3


def validate_owner_scope(owner_scope: str) -> str:
    """Validate and return a verified caller/owner scope identifier."""
    clean = (owner_scope or "").strip()
    if not _SCOPE_RE.fullmatch(clean):
        raise PermissionError("Missing or invalid caller scope")
    return clean


def scope_storage_tag(owner_scope: str) -> str:
    """Map a verified scope string to a bounded collision-resistant directory name."""
    clean = validate_owner_scope(owner_scope)
    return f"s_{hashlib.sha256(clean.encode('utf-8')).hexdigest()[:16]}"


def validate_http_url(url: str) -> str:
    """Strictly allow only http:// or https:// URLs with a host; reject local file/script schemes."""
    raw = (url or "").strip()
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("Only http:// and https:// URLs with a valid host are allowed")
    if len(raw) > 2048:
        raise ValueError("URL exceeds maximum allowed length (2048)")
    return parsed.geturl()


def validate_profile_name(profile: str) -> str:
    clean = (profile or "default").strip() or "default"
    if not _PROFILE_RE.fullmatch(clean):
        raise ValueError("Invalid browser profile name (expected 1..32 alphanumeric/_/- characters)")
    return clean


def find_chromium_binary() -> str | None:
    """Locate Edge or Chrome binary on host (or explicit test override via MCP_BROWSER_TEST_BINARY)."""
    override = (os.environ.get("MCP_BROWSER_TEST_BINARY") or "").strip()
    if override and Path(override).is_file():
        return str(Path(override).resolve())
    local_app = os.environ.get("LOCALAPPDATA") or ""
    candidates = [
        "msedge",
        "chrome",
        "chromium",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    if local_app:
        candidates.extend([
            str(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe"),
            str(Path(local_app) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
        ])
    for cand in candidates:
        found = shutil.which(cand) or (cand if os.path.isabs(cand) and Path(cand).is_file() else None)
        if found:
            return str(Path(found).resolve())
    return None


def _assign_windows_job(pid: int) -> int | None:
    """Bind spawned browser process to a kill-on-close Job Object on Windows."""
    if sys.platform != "win32":
        return None
    try:
        kernel32 = ctypes.windll.kernel32
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        # JOBOBJECT_EXTENDED_LIMIT_INFORMATION -> BasicLimitInformation.LimitFlags = 0x2000 (KILL_ON_JOB_CLOSE)
        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class _EXTENDED_LIMIT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC_LIMIT),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _EXTENDED_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0x2000
        # JobObjectExtendedLimitInformation = 9
        if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            kernel32.CloseHandle(job)
            return None
        # PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
        proc_h = kernel32.OpenProcess(0x0101, False, int(pid))
        if not proc_h:
            kernel32.CloseHandle(job)
            return None
        ok = kernel32.AssignProcessToJobObject(job, proc_h)
        kernel32.CloseHandle(proc_h)
        if not ok:
            kernel32.CloseHandle(job)
            return None
        return int(job)
    except Exception:  # noqa: BLE001
        return None


def _close_windows_job(handle: int | None) -> None:
    if sys.platform != "win32" or not handle:
        return
    try:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:  # noqa: BLE001
        pass


@dataclass
class BrowserSession:
    session_id: str
    profile: str
    profile_dir: Path
    port: int
    ws_url: str
    pid: int
    headless: bool
    created_at: float
    last_used_at: float
    owner_scope: str = ""
    current_url: str = "about:blank"
    title: str = ""
    process: subprocess.Popen[Any] | None = None
    job_handle: int | None = None


class IsolatedCdpSessionManager:
    """Manages bounded isolated Edge/Chrome CDP sessions under extension data storage."""

    def __init__(self, data_dir: Path) -> None:
        self._data_dir = Path(data_dir).resolve()
        self._profiles_root = (self._data_dir / "profiles").resolve()
        self._captures_root = (self._data_dir / "captures").resolve()
        self._lock = threading.RLock()
        self._sessions: dict[str, BrowserSession] = {}
        self._max_sessions = 2
        self._idle_ttl_s = 300.0
        atexit.register(self.close_all)

    def _ensure_dirs(self) -> None:
        self._profiles_root.mkdir(parents=True, exist_ok=True)
        self._captures_root.mkdir(parents=True, exist_ok=True)

    def _safe_scope_profile_root(self, owner_scope: str) -> Path:
        self._ensure_dirs()
        tag = scope_storage_tag(owner_scope)
        scope_root = (self._profiles_root / tag).resolve()
        scope_root.relative_to(self._profiles_root)
        return scope_root

    def _safe_profile_dir(self, profile: str, *, owner_scope: str) -> Path:
        clean = validate_profile_name(profile)
        scope_root = self._safe_scope_profile_root(owner_scope)
        scope_root.mkdir(parents=True, exist_ok=True)
        target = (scope_root / clean).resolve()
        target.relative_to(scope_root)
        target.mkdir(parents=True, exist_ok=True)
        return target

    def _safe_captures_dir(self, *, owner_scope: str) -> Path:
        self._ensure_dirs()
        tag = scope_storage_tag(owner_scope)
        target = (self._captures_root / tag).resolve()
        target.relative_to(self._captures_root)
        target.mkdir(parents=True, exist_ok=True)
        return target

    def list_profiles(self, *, owner_scope: str) -> list[str]:
        scope_root = (self._profiles_root / scope_storage_tag(owner_scope)).resolve()
        if not scope_root.is_dir():
            return []
        return sorted(p.name for p in scope_root.iterdir() if p.is_dir())

    def list_profile_entries(self, *, owner_scope: str) -> list[tuple[str, str]]:
        scope_root = (self._profiles_root / scope_storage_tag(owner_scope)).resolve()
        if not scope_root.is_dir():
            return []
        return sorted((p.name, str(p.resolve())) for p in scope_root.iterdir() if p.is_dir())

    def prune_stale(self) -> None:
        now = time.monotonic()
        with self._lock:
            stale_ids = [
                sid
                for sid, sess in list(self._sessions.items())
                if (sess.process is not None and sess.process.poll() is not None)
                or (now - sess.last_used_at > self._idle_ttl_s)
            ]
            for sid in stale_ids:
                self._close_session_locked(sid)

    def _close_session_locked(self, session_id: str) -> bool:
        sess = self._sessions.pop(session_id, None)
        if sess is None:
            return False
        if sess.process is not None and sess.process.poll() is None:
            try:
                sess.process.terminate()
                sess.process.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    sess.process.kill()
                except Exception:  # noqa: BLE001
                    pass
        _close_windows_job(sess.job_handle)
        return True

    def close_session(self, session_id: str, *, owner_scope: str) -> bool:
        scope = validate_owner_scope(owner_scope)
        clean = (session_id or "").strip()
        with self._lock:
            sess = self._sessions.get(clean)
            if sess is None:
                return False
            if sess.owner_scope != scope:
                raise PermissionError("Browser session belongs to another caller and cannot be closed")
            return self._close_session_locked(clean)

    def close_all(self) -> int:
        with self._lock:
            count = len(self._sessions)
            for sid in list(self._sessions):
                self._close_session_locked(sid)
            return count

    def list_sessions(self, *, owner_scope: str) -> list[dict[str, Any]]:
        scope = validate_owner_scope(owner_scope)
        self.prune_stale()
        with self._lock:
            return [
                {
                    "session_id": s.session_id,
                    "profile": s.profile,
                    "pid": s.pid,
                    "port": s.port,
                    "headless": s.headless,
                    "current_url": s.current_url,
                    "title": s.title,
                    "profile_dir": str(s.profile_dir),
                }
                for s in self._sessions.values()
                if s.owner_scope == scope
            ]

    def start_session(
        self,
        *,
        owner_scope: str,
        profile: str = "default",
        headless: bool = True,
        max_sessions: int = 2,
        timeout_s: float = 12.0,
    ) -> BrowserSession:
        scope = validate_owner_scope(owner_scope)
        self.prune_stale()
        prof_name = validate_profile_name(profile)
        prof_dir = self._safe_profile_dir(prof_name, owner_scope=scope)
        cap = max(1, min(int(max_sessions), _HARD_MAX_SESSIONS))
        binary = find_chromium_binary()
        if not binary:
            raise CdpError("No Chromium-based browser executable (msedge/chrome) detected on host")

        with self._lock:
            for existing in self._sessions.values():
                if (
                    existing.owner_scope == scope
                    and existing.profile == prof_name
                    and existing.headless == bool(headless)
                ):
                    existing.last_used_at = time.monotonic()
                    return existing
            if len(self._sessions) >= cap:
                own_sessions = [s for s in self._sessions.values() if s.owner_scope == scope]
                if not own_sessions:
                    raise CdpError(
                        f"Maximum concurrent isolated browser sessions ({cap}) currently in use by other callers"
                    )
                oldest = min(own_sessions, key=lambda s: s.last_used_at)
                self._close_session_locked(oldest.session_id)

            active_port_file = prof_dir / "DevToolsActivePort"
            try:
                active_port_file.unlink(missing_ok=True)
            except OSError:
                pass

            args = [
                binary,
                f"--user-data-dir={prof_dir}",
                "--remote-debugging-port=0",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-extensions",
                "--disable-popup-blocking",
            ]
            if headless:
                args.extend(["--headless=new", "--disable-gpu"])
            args.append("about:blank")

            kw: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if sys.platform == "win32":
                kw["creationflags"] = (
                    getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                    | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                )

            proc = subprocess.Popen(args, **kw)
            job = _assign_windows_job(proc.pid)
            port = 0
            deadline = time.monotonic() + max(4.0, timeout_s)
            try:
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise CdpError(f"Browser process exited early with code {proc.returncode}")
                    if active_port_file.is_file():
                        try:
                            lines = active_port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                            if lines and lines[0].strip().isdigit():
                                candidate_port = int(lines[0].strip())
                                if candidate_port > 0:
                                    fetch_version_info(candidate_port, timeout_s=1.5)
                                    port = candidate_port
                                    break
                        except (OSError, ValueError, CdpError):
                            pass
                    time.sleep(0.1)
                if port <= 0:
                    raise CdpError("Timed out waiting for isolated browser DevToolsActivePort")
                target = create_page_target(port, timeout_s=4.0)
                ws_url = str(target.get("webSocketDebuggerUrl") or "")
                sid = f"cdp_{secrets.token_hex(4)}"
                now = time.monotonic()
                sess = BrowserSession(
                    session_id=sid,
                    profile=prof_name,
                    profile_dir=prof_dir,
                    port=port,
                    ws_url=ws_url,
                    pid=proc.pid,
                    headless=bool(headless),
                    created_at=now,
                    last_used_at=now,
                    owner_scope=scope,
                    process=proc,
                    job_handle=job,
                )
                self._sessions[sid] = sess
                return sess
            except Exception:
                try:
                    proc.terminate()
                except Exception:  # noqa: BLE001
                    pass
                _close_windows_job(job)
                raise

    def get_or_attach(self, session_id: str = "", *, owner_scope: str) -> BrowserSession:
        scope = validate_owner_scope(owner_scope)
        self.prune_stale()
        clean = (session_id or "").strip()
        with self._lock:
            if clean:
                if not _SESSION_ID_RE.fullmatch(clean) or clean not in self._sessions:
                    raise KeyError(f"Unknown or closed browser session: {clean}")
                sess = self._sessions[clean]
                if sess.owner_scope != scope:
                    raise PermissionError("Browser session belongs to another caller and cannot be accessed")
                sess.last_used_at = time.monotonic()
                return sess
            own_sessions = [s for s in self._sessions.values() if s.owner_scope == scope]
            if not own_sessions:
                raise KeyError("No active browser session for current caller; call browser_session_start or browser_open_url first")
            sess = max(own_sessions, key=lambda s: s.last_used_at)
            sess.last_used_at = time.monotonic()
            return sess

    def _with_client(
        self,
        session_id: str,
        fn: Any,
        *,
        owner_scope: str,
        timeout_s: float = 12.0,
    ) -> Any:
        sess = self.get_or_attach(session_id, owner_scope=owner_scope)
        client = CdpWebSocketClient(sess.ws_url, timeout_s=timeout_s)
        try:
            res = fn(sess, client)
            sess.last_used_at = time.monotonic()
            return res
        finally:
            client.close()

    def navigate(
        self,
        url: str,
        *,
        owner_scope: str,
        session_id: str = "",
        profile: str = "default",
        headless: bool = True,
        max_sessions: int = 2,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        scope = validate_owner_scope(owner_scope)
        clean_url = validate_http_url(url)
        if session_id:
            sess = self.get_or_attach(session_id, owner_scope=scope)
        else:
            sess = self.start_session(
                owner_scope=scope,
                profile=profile,
                headless=headless,
                max_sessions=max_sessions,
                timeout_s=timeout_s,
            )

        def _nav(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            client.call("Page.enable", {}, timeout_s=timeout_s)
            client.call("Runtime.enable", {}, timeout_s=timeout_s)
            nav_res = client.call("Page.navigate", {"url": clean_url}, timeout_s=timeout_s)
            deadline = time.monotonic() + min(timeout_s, 10.0)
            state = "loading"
            title = ""
            final_url = clean_url
            while time.monotonic() < deadline:
                ev = client.call(
                    "Runtime.evaluate",
                    {
                        "expression": "JSON.stringify({ready: document.readyState, title: document.title || '', url: location.href || ''})",
                        "returnByValue": True,
                    },
                    timeout_s=3.0,
                )
                raw_val = ((ev.get("result") or {}).get("value") if isinstance(ev.get("result"), dict) else "") or ""
                if raw_val:
                    try:
                        parsed = json.loads(raw_val)
                        state = str(parsed.get("ready") or "loading")
                        title = str(parsed.get("title") or "")[:300]
                        final_url = str(parsed.get("url") or clean_url)[:2048]
                        if state in ("interactive", "complete") and final_url != "about:blank":
                            break
                    except ValueError:
                        pass
                time.sleep(0.15)
            s.current_url = final_url
            s.title = title
            return {
                "opened": True,
                "session_id": s.session_id,
                "profile": s.profile,
                "profile_dir": str(s.profile_dir),
                "pid": s.pid,
                "url": final_url,
                "title": title,
                "ready_state": state,
                "frame_id": str(nav_res.get("frameId") or ""),
                "error_text": str(nav_res.get("errorText") or ""),
            }

        return self._with_client(sess.session_id, _nav, owner_scope=scope, timeout_s=timeout_s)

    def extract_text(self, session_id: str = "", max_chars: int = 8000, *, owner_scope: str) -> dict[str, Any]:
        cap = max(200, min(int(max_chars), _MAX_TEXT_CHARS))

        def _do(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            ev = client.call(
                "Runtime.evaluate",
                {
                    "expression": (
                        f"(() => {{ const txt = (document.body ? document.body.innerText : '') || ''; "
                        f"return JSON.stringify({{url: location.href || '', title: document.title || '', text: txt.slice(0, {cap}), truncated: txt.length > {cap}}}); }})()"
                    ),
                    "returnByValue": True,
                },
                timeout_s=8.0,
            )
            data = json.loads(((ev.get("result") or {}).get("value")) or "{}")
            s.current_url = str(data.get("url") or s.current_url)
            s.title = str(data.get("title") or s.title)
            return {
                "session_id": s.session_id,
                "url": s.current_url,
                "title": s.title,
                "text": str(data.get("text") or ""),
                "truncated": bool(data.get("truncated", False)),
            }

        return self._with_client(session_id, _do, owner_scope=owner_scope)

    def extract_links(self, session_id: str = "", limit: int = 50, *, owner_scope: str) -> dict[str, Any]:
        cap = max(1, min(int(limit), _MAX_LINKS))

        def _do(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            ev = client.call(
                "Runtime.evaluate",
                {
                    "expression": (
                        f"(() => {{ const items = Array.from(document.querySelectorAll('a[href]')).slice(0, {cap})"
                        f".map(a => ({{text: (a.innerText || a.textContent || '').trim().slice(0, 120), href: String(a.href || '').slice(0, 512)}}))"
                        f".filter(x => x.href.startsWith('http://') || x.href.startsWith('https://')); "
                        f"return JSON.stringify({{url: location.href || '', title: document.title || '', links: items}}); }})()"
                    ),
                    "returnByValue": True,
                },
                timeout_s=8.0,
            )
            data = json.loads(((ev.get("result") or {}).get("value")) or "{}")
            return {
                "session_id": s.session_id,
                "url": str(data.get("url") or s.current_url),
                "title": str(data.get("title") or s.title),
                "links": list(data.get("links") or []),
            }

        return self._with_client(session_id, _do, owner_scope=owner_scope)

    def dom_summary(self, session_id: str = "", *, owner_scope: str) -> dict[str, Any]:
        def _do(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            ev = client.call(
                "Runtime.evaluate",
                {
                    "expression": (
                        "(() => JSON.stringify({"
                        "url: location.href || '', title: document.title || '', ready: document.readyState || '',"
                        "headings: Array.from(document.querySelectorAll('h1,h2,h3')).slice(0, 20).map(h => h.tagName + ': ' + (h.innerText || '').trim().slice(0, 100)),"
                        "forms: document.querySelectorAll('form').length,"
                        "inputs: document.querySelectorAll('input,textarea,select').length,"
                        "buttons: document.querySelectorAll('button,[role=button]').length,"
                        "links: document.querySelectorAll('a[href]').length"
                        "}))()"
                    ),
                    "returnByValue": True,
                },
                timeout_s=8.0,
            )
            data = json.loads(((ev.get("result") or {}).get("value")) or "{}")
            return {"session_id": s.session_id, **data}

        return self._with_client(session_id, _do, owner_scope=owner_scope)

    def screenshot(self, session_id: str = "", *, owner_scope: str) -> dict[str, Any]:
        scope_captures = self._safe_captures_dir(owner_scope=owner_scope)

        def _do(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            res = client.call("Page.captureScreenshot", {"format": "png", "fromSurface": True}, timeout_s=10.0)
            b64 = str(res.get("data") or "")
            raw = base64.b64decode(b64) if b64 else b""
            if len(raw) > _MAX_SCREENSHOT_BYTES:
                raise CdpError("Captured screenshot exceeded 2 MB safety limit")
            fname = f"{s.session_id}_{int(time.time())}.png"
            out_path = (scope_captures / fname).resolve()
            out_path.relative_to(scope_captures)
            out_path.write_bytes(raw)
            return {
                "session_id": s.session_id,
                "url": s.current_url,
                "path": str(out_path),
                "size_bytes": len(raw),
            }

        return self._with_client(session_id, _do, owner_scope=owner_scope)

    def click_selector(self, selector: str, session_id: str = "", *, owner_scope: str) -> dict[str, Any]:
        sel = (selector or "").strip()
        if not sel or len(sel) > 256:
            raise ValueError("Invalid CSS selector")

        def _do(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            ev = client.call(
                "Runtime.evaluate",
                {
                    "expression": (
                        f"(() => {{ const el = document.querySelector({json.dumps(sel)}); "
                        f"if (!el) return JSON.stringify({{clicked: false, reason: 'Element not found'}}); "
                        f"el.click(); return JSON.stringify({{clicked: true, tag: el.tagName}}); }})()"
                    ),
                    "returnByValue": True,
                },
                timeout_s=8.0,
            )
            data = json.loads(((ev.get("result") or {}).get("value")) or "{}")
            return {"session_id": s.session_id, "selector": sel, **data}

        return self._with_client(session_id, _do, owner_scope=owner_scope)

    def fill_selector(self, selector: str, value: str, session_id: str = "", *, owner_scope: str) -> dict[str, Any]:
        sel = (selector or "").strip()
        if not sel or len(sel) > 256:
            raise ValueError("Invalid CSS selector")
        val = str(value or "")[:4096]

        def _do(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            ev = client.call(
                "Runtime.evaluate",
                {
                    "expression": (
                        f"(() => {{ const el = document.querySelector({json.dumps(sel)}); "
                        f"if (!el) return JSON.stringify({{filled: false, reason: 'Element not found'}}); "
                        f"if (String(el.type || '').toLowerCase() === 'password') return JSON.stringify({{filled: false, reason: 'Password fields are blocked for automated typing'}}); "
                        f"el.focus(); el.value = {json.dumps(val)}; "
                        f"el.dispatchEvent(new Event('input', {{bubbles: true}})); "
                        f"el.dispatchEvent(new Event('change', {{bubbles: true}})); "
                        f"return JSON.stringify({{filled: true, tag: el.tagName}}); }})()"
                    ),
                    "returnByValue": True,
                },
                timeout_s=8.0,
            )
            data = json.loads(((ev.get("result") or {}).get("value")) or "{}")
            return {"session_id": s.session_id, "selector": sel, **data}

        return self._with_client(session_id, _do, owner_scope=owner_scope)

    def wait_for_selector(
        self,
        selector: str,
        session_id: str = "",
        timeout_s: float = 8.0,
        *,
        owner_scope: str,
    ) -> dict[str, Any]:
        sel = (selector or "").strip()
        if not sel or len(sel) > 256:
            raise ValueError("Invalid CSS selector")
        cap = max(0.5, min(float(timeout_s), 20.0))

        def _do(s: BrowserSession, client: CdpWebSocketClient) -> dict[str, Any]:
            deadline = time.monotonic() + cap
            while time.monotonic() < deadline:
                ev = client.call(
                    "Runtime.evaluate",
                    {
                        "expression": f"Boolean(document.querySelector({json.dumps(sel)}))",
                        "returnByValue": True,
                    },
                    timeout_s=3.0,
                )
                if bool((ev.get("result") or {}).get("value")):
                    return {"session_id": s.session_id, "selector": sel, "found": True}
                time.sleep(0.15)
            return {"session_id": s.session_id, "selector": sel, "found": False}

        return self._with_client(session_id, _do, owner_scope=owner_scope, timeout_s=cap + 2.0)
