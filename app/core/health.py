"""Asynchronous, generation-scoped health probes with strict destinations and hard limits."""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from PyQt6.QtCore import QObject, QTimer, QUrl, pyqtSignal
from PyQt6.QtNetwork import QNetworkAccessManager, QNetworkCookieJar, QNetworkProxy, QNetworkReply, QNetworkRequest

PROBE_TIMEOUT_MS = 1500
PUBLIC_TIMEOUT_MS = 5000
MAX_RESPONSE_BYTES = 64 * 1024
HEALTH_USER_AGENT = "MCPApp-HealthCheck"


def loopback_http_url(host: str, port: int, path: str = "") -> str:
    """Plain HTTP is permitted only for a numeric loopback target, never a public origin."""
    if host not in ("127.0.0.1", "localhost", "::1") or not 1 <= port <= 65535:
        raise ValueError("Expected a loopback host and valid port")
    if path and (not path.startswith("/") or path.startswith("//") or any(c in path for c in ("?", "#", "\\"))):
        raise ValueError("Expected a literal local endpoint path")
    numeric_host = "[::1]" if host == "::1" else "127.0.0.1"
    return urlunsplit(("http", f"{numeric_host}:{port}", path, "", ""))


def canonical_public_origin(url: str) -> str:
    """Strict HTTPS origin from an approved resource URL; never repair ambiguous URLs."""
    if not url or any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url:
        return ""
    try:
        p = urlsplit(url)
        host = (p.hostname or "").encode("idna").decode("ascii").lower()
        port = p.port
        if (p.scheme != "https" or not host or p.username is not None or p.password is not None
                or p.query or p.fragment or "?" in url or "#" in url or host.endswith(".")
                or "*" in host or "%" in host or "." not in host or port == 0):
            return ""
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                return ""
        except ValueError:
            if not all(part and all(c.isalnum() or c == "-" for c in part) for part in host.split(".")):
                return ""
        return "https://" + host + (f":{port}" if port and port != 443 else "")
    except (ValueError, UnicodeError):
        return ""


@dataclass(frozen=True)
class HealthObservation:
    target: str
    outcome: str
    status: int | None
    latency_ms: float | None
    checked_at: float
    generation: int

    @property
    def ok(self) -> bool:
        return self.outcome == "healthy"


class _NoCookies(QNetworkCookieJar):
    def cookiesForUrl(self, url):  # noqa: N802
        return []

    def setCookiesFromUrl(self, cookies, url):  # noqa: N802
        return False


class HealthMonitor(QObject):
    server_health = pyqtSignal(bool, arguments=["healthy"])
    tunnel_health = pyqtSignal(bool, arguments=["healthy"])
    observed = pyqtSignal(object, arguments=["observation"])

    def __init__(
        self,
        host: str,
        port: int,
        metrics_port: int,
        health_path: str = "/health",
        interval_ms: int = 2000,
        parent: QObject | None = None,
        *,
        provider_interval_s: float = 5.0,
        public_interval_s: float = 10.0,
        auth_interval_s: float = 60.0,
    ) -> None:
        # PyQt's QObject stub narrows parent to Self; Qt accepts any QObject parent.
        super().__init__(parent)  # type: ignore[arg-type]
        # Loopback only, regardless of externally exposed bind address.
        loopback = "::1" if host == "::1" else "127.0.0.1"
        path = health_path if health_path.startswith("/") else f"/{health_path}"
        if any(c in path for c in ("?", "#", "\\")) or path.startswith("//"):
            path = "/health"
        self._health_url = QUrl(loopback_http_url(loopback, port, path))
        self._ready_url = QUrl(f"http://127.0.0.1:{metrics_port}/ready")
        self._nam = QNetworkAccessManager(self)
        self._nam.setProxy(QNetworkProxy(QNetworkProxy.ProxyType.NoProxy))
        self._nam.setCookieJar(_NoCookies(self._nam))
        self._timer = QTimer(self)
        self._timer.setInterval(interval_ms)
        self._timer.timeout.connect(self.probe_now)
        self._active = False
        self._generation = 0
        self._replies: dict[str, QNetworkReply] = {}
        self._public_origin = ""
        self._public_path = "/health"
        self._auth_path = "/mcp"
        self._provider_interval_s = max(1.0, float(provider_interval_s))
        self._public_interval_s = max(2.0, float(public_interval_s))
        self._auth_interval_s = max(5.0, float(auth_interval_s))
        self._next_provider = 0.0
        self._next_public = 0.0
        self._next_auth = 0.0
        self._auth_confirmed = False
        self._check_tunnel = False

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def check_tunnel(self) -> bool:
        return self._check_tunnel

    @check_tunnel.setter
    def check_tunnel(self, enabled: bool) -> None:
        val = bool(enabled)
        if val and not self._check_tunnel:
            self._next_provider = 0.0
        self._check_tunnel = val

    @property
    def health_path(self) -> str:
        return self._health_url.path()

    def set_public_endpoint(self, resource_url: str, *, path_only: bool = False) -> None:
        origin = canonical_public_origin(resource_url) if resource_url else ""
        auth_path = urlsplit(resource_url).path if origin else "/mcp"
        if not auth_path.startswith("/") or auth_path.startswith("//"):
            origin = ""
        public_path = auth_path if path_only else self.health_path
        if (origin, public_path, auth_path) == (self._public_origin, self._public_path, self._auth_path):
            return
        # Invalidate before abort: even a synchronously delivered abort result is stale.
        self._generation += 1
        self._abort_replies()
        self._public_origin, self._public_path, self._auth_path = origin, public_path, auth_path
        self._next_public = 0.0
        self._next_auth = 0.0
        self._auth_confirmed = False

    def start(self) -> None:
        self._active = True
        self._generation += 1
        self._next_provider = 0.0
        self._next_public = 0.0
        self._next_auth = 0.0
        self._auth_confirmed = False
        self._timer.start()

    def _abort_replies(self) -> None:
        replies = list(self._replies.values())
        self._replies.clear()
        for reply in replies:
            reply.abort()

    def stop(self) -> None:
        self._active = False
        self._generation += 1
        self._timer.stop()
        self._check_tunnel = False
        self._auth_confirmed = False
        self._abort_replies()

    def probe_public_now(self) -> None:
        """Immediately probe public and protected auth endpoints if configured."""
        if not self._active or not self._public_origin:
            return
        self._next_public = 0.0
        self._next_auth = 0.0
        self.probe_now()

    def probe_now(self) -> None:
        if not self._active:
            return
        now = time.monotonic()
        self._probe("local", self._health_url, PROBE_TIMEOUT_MS)
        if self._check_tunnel and now >= self._next_provider:
            self._next_provider = now + self._provider_interval_s
            self._probe("provider", self._ready_url, PROBE_TIMEOUT_MS)
        if self._public_origin:
            same_path = self._public_path == self._auth_path
            if now >= self._next_public:
                self._next_public = now + self._public_interval_s
                if same_path:
                    self._next_auth = now + self._auth_interval_s
                self._probe(
                    "public",
                    QUrl(self._public_origin + self._public_path),
                    PUBLIC_TIMEOUT_MS,
                    protected=same_path,
                )
            if not same_path and now >= self._next_auth:
                self._next_auth = now + self._auth_interval_s
                self._probe(
                    "auth",
                    QUrl(self._public_origin + self._auth_path),
                    PUBLIC_TIMEOUT_MS,
                    protected=True,
                )

    def _probe(self, target: str, url: QUrl, timeout_ms: int, *, protected: bool = False) -> None:
        if target in self._replies:
            return
        generation = self._generation
        started = time.monotonic()
        reply = self._nam.get(self._request(url, timeout_ms))
        if reply is None:
            return
        self._replies[target] = reply
        reply.setReadBufferSize(MAX_RESPONSE_BYTES + 1)
        deadline = QTimer(reply)
        deadline.setSingleShot(True)
        reason = [""]
        received = [0]

        def abort(why: str) -> None:
            if not reply.isFinished():
                reason[0] = why
                reply.abort()

        def read() -> None:
            received[0] += len(bytes(reply.readAll()))
            if received[0] > MAX_RESPONSE_BYTES:
                abort("response_too_large")

        def finished() -> None:
            deadline.stop()
            read()
            if self._replies.get(target) is reply:
                self._replies.pop(target, None)
            status = reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute)
            error = reply.error()
            reply.deleteLater()
            if not self._active or generation != self._generation:
                return
            if reason[0]:
                outcome = reason[0]
            elif error == QNetworkReply.NetworkError.SslHandshakeFailedError:
                outcome = "tls_error"
            elif error == QNetworkReply.NetworkError.HostNotFoundError:
                outcome = "dns_error"
            elif error == QNetworkReply.NetworkError.TimeoutError:
                outcome = "timeout"
            elif status is not None and 300 <= int(status) < 400:
                outcome = "redirect_refused"
            elif protected and status == 401:
                outcome = "healthy"  # the protected MCP entrypoint is reachable and still requires auth
            elif status in (401, 403):
                outcome = "auth_error"
            elif status == 200 and not protected and error == QNetworkReply.NetworkError.NoError:
                outcome = "healthy"
            elif status is not None:
                outcome = "auth_unverified" if protected and status == 200 else "http_error"
            else:
                outcome = "connect_error"
            observation = HealthObservation(target, outcome, int(status) if status is not None else None,
                                            (time.monotonic() - started) * 1000, time.monotonic(), generation)
            if target == "auth" or (target == "public" and protected and self._public_path == self._auth_path):
                if observation.ok:
                    self._auth_confirmed = True
                elif outcome in ("timeout", "dns_error", "connect_error", "http_error"):
                    self._next_auth = min(self._next_auth, observation.checked_at + self._public_interval_s)
            elif target == "public" and observation.ok and not self._auth_confirmed and self._public_path != self._auth_path:
                self._next_auth = min(self._next_auth, observation.checked_at + 0.5)
            self.observed.emit(observation)
            if target == "public" and protected and self._public_path == self._auth_path:
                self.observed.emit(
                    HealthObservation(
                        "auth",
                        outcome,
                        observation.status,
                        observation.latency_ms,
                        observation.checked_at,
                        generation,
                    )
                )
            if target == "local":
                self.server_health.emit(observation.ok)
            elif target == "provider":
                self.tunnel_health.emit(observation.ok)

        reply.readyRead.connect(read)
        reply.finished.connect(finished)
        deadline.timeout.connect(lambda: abort("timeout"))
        deadline.start(timeout_ms)  # includes DNS, connect, TLS, reads; transfer timeout alone is inactivity only

    @staticmethod
    def _request(url: QUrl, timeout_ms: int = PROBE_TIMEOUT_MS) -> QNetworkRequest:
        request = QNetworkRequest(url)
        request.setTransferTimeout(timeout_ms)
        request.setAttribute(QNetworkRequest.Attribute.RedirectPolicyAttribute,
                             QNetworkRequest.RedirectPolicy.ManualRedirectPolicy)
        request.setAttribute(QNetworkRequest.Attribute.AuthenticationReuseAttribute, QNetworkRequest.LoadControl.Manual)
        request.setRawHeader(b"User-Agent", HEALTH_USER_AGENT.encode())
        request.setRawHeader(b"Accept", b"application/json")
        return request
