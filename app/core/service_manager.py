"""Оркестратор: единственная точка, с которой разговаривает GUI.

    GUI ──start_all()/stop_all()──▶ ServiceManager ──▶ ManagedProcess("server")
    GUI ◀─────── сигналы ──────── ServiceManager ──▶ ManagedProcess("tunnel")
                                         │
                                         ├──▶ HealthMonitor (GET :8000/health, /ready)
                                         └──▶ ProxyBridge (мосты cloudflared → прокси, app/core/edge_relay.py)

Два режима туннеля:

* quick (временный *.trycloudflare.com, по умолчанию): preflight -> tunnel -> (cloudflared
  напечатал адрес) -> server. Серверу нужен свой публичный адрес
  (resource_server_url для OAuth-метаданных и проверки токена), а он появляется
  только после старта туннеля. Если cloudflared перезапустится и выдаст новый
  адрес — сервер перезапускается с ним.
  Если cloudflared не смог запросить адрес («failed to request quick Tunnel»), вместо
  слепых перезапусков запускается диагностика сети (app/core/netcheck.py): где
  обрывается связь с Cloudflare. Нет связи — останавливаемся сразу с подсказкой.
  С включённым прокси диагностика не запускается: прямая проверка сети тут ничего не скажет.
* named (свой домен): preflight -> server -> (сервер ответил) -> tunnel -> (/ready = 200).
  Адрес постоянный. Два источника настройки:
    - мастер «Свой домен» (domain.json): `cloudflared tunnel run`, ключ туннеля — в TUNNEL_TOKEN;
    - ручная настройка по инструкции: config.yml + `cloudflared tunnel run`.
  Мастер в приоритете.

Прокси (вкладка «Прокси», proxy.json): перед каждым запуском туннеля поднимаются локальные
мосты, cloudflared получает --edge 127.0.0.1:… (и --quick-service для временного адреса),
протокол принудительно http2 — через SOCKS5/HTTP CONNECT идёт только TCP.

Остановка всегда: tunnel -> server (сначала закрываем вход извне).

Токен и адрес передаются бэкенду переменными окружения (MCP_SECRET_TOKEN,
MCP_PUBLIC_URL…), а не аргументами: аргументы видны в Диспетчере задач.
"""
from __future__ import annotations

import fnmatch
import os
import re
import secrets
import socket
import threading
import time
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psutil
from PyQt6.QtCore import QObject, QTimer, pyqtSignal

from app.config import (
    PROVIDER_CF_NAMED,
    PROVIDER_CF_QUICK,
    PROVIDER_LOCAL,
    PROVIDER_NGROK,
    PROVIDER_NONE,
    PROVIDER_TAILSCALE,
    REMOVED_PROVIDER_OPENAI,
    TUNNEL_MODES,
    TUNNEL_NAMED,
    TUNNEL_QUICK,
    Settings,
    normalize_public_url,
)
from app.core import domain_state, token_store
from app.core import proxy as px
from app.core.admin_client import LocalAdminClient
from app.core.edge_relay import ProxyBridge
from app.core.connection_history import ConnectionHistory
from app.core.health import HealthMonitor, HealthObservation, canonical_public_origin
from app.core.logging_manager import get_logging_manager, infer_level
from app.core.netcheck import Diagnosis, diagnose_quick_tunnel
from app.core.network_watch import SystemResilienceMonitor
from app.core.process import ManagedProcess, ProcState
from app.core.reconnect import BackoffPolicy, RecoveryBudget
from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.core.tunnel_log import TunnelLogDisplayFilter, classify_tunnel_error, classify_tunnel_event
from app.core.tunnels import (
    ALL_PROVIDERS,
    CloudflareNamedProvider,
    ConnectionIdentity,
    ConnectionManager,
    IssuerTransitionWarning,
    NgrokProvider,
    TailscaleFunnelProvider,
)
from app.core.tunnels.ngrok import parse_ngrok_log_line
from app.paths import (
    backend_command,
    default_backend_workdir,
    is_frozen,
    project_root,
    resolve_cloudflared,
    user_data_dir,
)

SERVER = "server"
TUNNEL = "tunnel"
APP = "app"  # источник служебных сообщений в логе

SERVER_READY_TIMEOUT_MS = 20_000
QUICK_URL_TIMEOUT_MS = 60_000  # столько ждём, пока trycloudflare.com выдаст адрес
TUNNEL_STARTUP_GRACE_MS = 30_000
HEALTH_DEGRADE_THRESHOLD = 2
HEALTH_RESTART_THRESHOLD = 3
PUBLIC_FRESH_S = 30.0
AUTH_FRESH_S = 150.0
MAX_RESTARTS = 5
STABLE_UPTIME_S = 60  # проработал здоровым дольше — счётчик перезапусков сбрасывается
VALID_PROTOCOLS = {"http2", "quic", "auto"}
DOMAIN_GUIDE_HINT = "Настроить: «Подключение» → «Свой домен» (мастер по токену API Cloudflare)."

# Адрес, который cloudflared печатает в рамке для quick tunnel. api.trycloudflare.com —
# это служебный адрес из сообщений об ошибках, а не наш.
QUICK_URL_RE = re.compile(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
# Так cloudflared сообщает, что не получил временный адрес (cmd/cloudflared/tunnel/quick_tunnel.go).
QUICK_PROVISION_ERRORS = (
    "failed to request quick tunnel",
    "quick tunnel provisioning failed",
    "failed to unmarshal quick tunnel",
    "failed to read quick-tunnel response",
)
QUICK_CONFIG_FILE = "quick-tunnel.yml"
# Непустой конфиг: на пустой cloudflared пишет «ERR Configuration file … was empty».
QUICK_CONFIG_TEXT = (
    "# MCP app: конфиг для временного адреса (quick tunnel).\n"
    "# Нужен, чтобы cloudflared НЕ читал ~/.cloudflared/config.yml вашего именованного туннеля.\n"
    "no-autoupdate: true\n"
)
_HOSTNAME_RE = re.compile(r"^\s*-?\s*hostname:\s*['\"]?([^'\"\s#]+)", re.MULTILINE)


class Overall(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"     # сервер отвечает И туннель подключён к Cloudflare
    DEGRADED = "degraded"   # что-то упало и перезапускается
    STOPPING = "stopping"
    ERROR = "error"         # не стартовали (preflight) или исчерпаны перезапуски


class ServiceManager(QObject):
    service_state_changed = pyqtSignal(str, object)  # (SERVER|TUNNEL, ProcState)
    overall_state_changed = pyqtSignal(object)       # Overall
    log_line = pyqtSignal(str, str)                  # (SERVER|TUNNEL|APP, строка)
    public_url_changed = pyqtSignal(str)             # текущий публичный адрес ('' = ещё нет)
    token_changed = pyqtSignal()
    settings_changed = pyqtSignal()                  # режим туннеля / параметры доступа / прокси
    # Результат диагностики из фонового потока (доставляется в поток GUI очередью Qt).
    _diagnosis_ready = pyqtSignal(int, object)       # (номер запуска, Diagnosis)
    recovery_changed = pyqtSignal()
    _provider_result = pyqtSignal(int, str, object)

    def __init__(self, settings: Settings, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.settings = settings
        self.server = ManagedProcess(SERVER, self)
        self.tunnel = ManagedProcess(TUNNEL, self)
        self._procs = {SERVER: self.server, TUNNEL: self.tunnel}

        for proc in self._procs.values():
            proc.log_line.connect(self._forward_log)
            proc.state_changed.connect(self._on_proc_state)
            proc.exited.connect(self._on_exited)
            proc.started.connect(self._on_process_started)

        self.health = HealthMonitor(
            settings.local_host(),
            settings.server_port,
            settings.metrics_port,
            health_path=settings.server_health_path,
            parent=self,
        )
        self.health.server_health.connect(self._on_server_health)
        self.health.tunnel_health.connect(self._on_tunnel_health)
        self.health.observed.connect(self._on_health_observation)
        # Строка access-лога uvicorn от нашей же проверки: ... "GET /health HTTP/1.1" 200 ...
        self._health_log_marker = f'"GET {self.health.health_path} '
        self._quic_hint_shown = False
        self._cancel_hint_shown = False
        self._origin_hint_shown = False
        self._tunnel_log_filter = TunnelLogDisplayFilter(window_seconds=60.0)

        # Мосты к Cloudflare через прокси. Лог из фоновых потоков мостов: emit сигнала
        # потокобезопасен, Qt доставит строку в поток GUI очередью.
        self._bridge = ProxyBridge(px.load(), log=self._log)
        self._proxy_hint_shown = False

        self._server_wait = QTimer(self)
        self._server_wait.setSingleShot(True)
        self._server_wait.timeout.connect(self._on_server_ready_timeout)

        self._quick_wait = QTimer(self)
        self._quick_wait.setSingleShot(True)
        self._quick_wait.timeout.connect(self._on_quick_url_timeout)

        self._tunnel_grace = QTimer(self)
        self._tunnel_grace.setSingleShot(True)

        self._retry_timer = QTimer(self)
        self._retry_timer.setSingleShot(True)
        self._retry_timer.timeout.connect(self._retry_due)
        self._retry_component = ""
        self._retry_generation = 0
        self._recovery_component_pending = ""
        self._retry_starting = False
        self._backoff = BackoffPolicy(
            base_seconds=2.0,
            max_seconds=60.0,
            jitter_ratio=0.25,
            max_attempts=MAX_RESTARTS,
            stable_uptime_seconds=STABLE_UPTIME_S,
        )
        self._redactor = SecretRedactor()
        self._budget = RecoveryBudget(self._backoff)
        self._observations: dict[str, HealthObservation] = {}
        self._bad_health = {SERVER: 0, TUNNEL: 0}
        self._public_bad_count = 0
        self._auth_bad_count = 0
        self._recovery_grace_generation = 0
        self._failure_count = 0
        self._last_failure = ""
        self._blocked_reason = ""
        self._recovery_phase = "stopped"
        self._connected_since: float | None = None
        self._previous_origin = ""
        self._url_changed_warning = False
        self._network_online: bool | None = None
        self._provider_busy = False
        self._provider_cancel = threading.Event()
        self._provider_thread: threading.Thread | None = None
        self._provider_result.connect(self._on_provider_result)
        self._history = ConnectionHistory(user_data_dir() / "tunnels" / "connection-history.json", redactor=self._redactor)
        self._resilience = SystemResilienceMonitor(interval_ms=5000, parent=self)
        self._resilience.system_resumed.connect(self._on_system_resumed)
        self._resilience.network_changed.connect(self._on_network_changed)
        self._resilience.network_state_changed.connect(self._on_network_state)
        self._recovery_timer = QTimer(self)
        self._recovery_timer.setSingleShot(True)
        self._recovery_timer.setInterval(5000)
        self._recovery_timer.timeout.connect(self._on_recovery_grace_timeout)
        self._want_running = False
        self._error = False
        self._overall = Overall.STOPPED

        self._quick_url = ""               # адрес текущего quick tunnel ('' — ещё не выдан)
        self._runtime_provider_url = ""    # runtime URL от ngrok / tailscale
        self._tailscale_active = False
        self._server_url = ""              # с каким адресом запущен текущий сервер
        self._server_restart_pending = False  # сервер останавливается, чтобы стартовать с новым адресом
        self._restart_all_pending = False     # после остановки всё запустить снова (новые настройки)

        self._logging = get_logging_manager()
        self.connections = ConnectionManager(user_data_dir())
        if self.connections.migrated_from_provider in (REMOVED_PROVIDER_OPENAI, PROVIDER_LOCAL):
            self.settings.migrated_from_provider = self.connections.migrated_from_provider
            self.settings.active_provider = PROVIDER_NONE
            self._save_settings()
        if settings.active_provider in ALL_PROVIDERS or settings.active_provider in (PROVIDER_LOCAL, PROVIDER_NONE):
            self.connections.set_active_provider(settings.active_provider)
        self._sync_named_provider_config()

        self._external_poll = QTimer(self)
        self._external_poll.setInterval(5000)
        self._external_poll.timeout.connect(self._poll_external_provider)

        # Диагностика сети при сбое выдачи временного адреса — один раз за запуск.
        self._run_id = 0                   # номер запуска: старые результаты игнорируются
        self._provision_failed = False     # cloudflared написал «failed to request quick Tunnel»
        self._diagnosing = False
        self._diagnosis: Diagnosis | None = None
        self._diagnosis_ready.connect(self._on_diagnosis)

        self._token_storage_error = ""
        self._admin_token = secrets.token_urlsafe(32)
        self._activity_hook_token = secrets.token_urlsafe(32)
        self._admin_port = 0
        self._redactor.register(self._admin_token, allow_short=True)
        self._redactor.register(self._activity_hook_token, allow_short=True)
        self._logging.register_secret(self._admin_token)
        self._logging.register_secret(self._activity_hook_token)
        self._token = self._load_or_create_token()
        if self._token:
            self._redactor.register(self._token, allow_short=True)
        if self.bearer_transport_token:
            self._redactor.register(self.bearer_transport_token, allow_short=True)
        for secret in self.connections.collect_secret_values():
            self._redactor.register(secret)

    # ================================================================== состояние
    @property
    def overall(self) -> Overall:
        return self._overall

    @property
    def recovery_phase(self) -> str:
        return self._recovery_phase

    @property
    def component_states(self) -> dict[str, str]:
        """Separate truthful states for backend, tunnel provider, and public MCP transport."""
        now = time.monotonic()
        if not self._want_running and not self.server.is_alive() and not self.tunnel.is_alive():
            return {"backend": "stopped", "tunnel": "stopped", "mcp_transport": "stopped"}

        local_obs = self._observations.get("local")
        if self.server.state == ProcState.FAILED:
            backend_state = "error"
        elif self.server.state == ProcState.STOPPING:
            backend_state = "stopping"
        elif self.server.state == ProcState.RUNNING and (local_obs is None or local_obs.ok):
            backend_state = "running"
        elif self.server.is_alive():
            backend_state = "degraded" if self._bad_health.get(SERVER, 0) >= HEALTH_DEGRADE_THRESHOLD else "starting"
        else:
            backend_state = "stopped"

        if self.active_provider == PROVIDER_LOCAL:
            tunnel_state = "local"
        elif self.active_provider == PROVIDER_NONE:
            tunnel_state = "stopped"
        elif self.active_provider == PROVIDER_TAILSCALE:
            tunnel_state = (
                "connected"
                if (self._tailscale_active and self._bad_health.get(TUNNEL, 0) == 0)
                else ("degraded" if self._tailscale_active else ("starting" if self._want_running else "stopped"))
            )
        elif self.tunnel.state == ProcState.FAILED:
            tunnel_state = "error"
        elif self.tunnel.state == ProcState.STOPPING:
            tunnel_state = "stopping"
        elif self.tunnel.state == ProcState.RUNNING:
            tunnel_state = "connected"
        elif self.tunnel.is_alive():
            tunnel_state = "degraded" if self._bad_health.get(TUNNEL, 0) >= HEALTH_DEGRADE_THRESHOLD else "starting"
        else:
            tunnel_state = "stopped"

        if self._blocked_reason:
            mcp_state = "blocked"
        elif self._budget.exhausted:
            mcp_state = "exhausted"
        elif not self._want_running:
            mcp_state = "stopping" if (self.server.is_alive() or self.tunnel.is_alive()) else "stopped"
        elif self._retry_timer.isActive() or self._retry_starting or self._recovery_component_pending:
            mcp_state = "recovering"
        elif self.active_provider == PROVIDER_LOCAL:
            mcp_state = "connected" if (backend_state == "running" and self._fresh_ok("local", now)) else "checking"
        elif backend_state != "running" or tunnel_state != "connected":
            mcp_state = "starting"
        elif self._fresh_ok("public", now) and self._fresh_ok("auth", now):
            mcp_state = "connected"
        elif self._observations.get("public"):
            mcp_state = "degraded"
        else:
            mcp_state = "checking"

        return {"backend": backend_state, "tunnel": tunnel_state, "mcp_transport": mcp_state}

    @property
    def is_active(self) -> bool:
        """True, пока пользователь хочет, чтобы всё работало (для кнопки Старт/Стоп)."""
        return self._want_running

    @property
    def active_provider(self) -> str:
        return self.settings.active_provider

    @property
    def is_quick(self) -> bool:
        return self.settings.active_provider == PROVIDER_CF_QUICK

    @property
    def is_diagnosing(self) -> bool:
        return self._diagnosing

    @property
    def connection_identity(self) -> ConnectionIdentity:
        if self.active_provider == PROVIDER_NONE:
            path = self.settings.mcp_path if self.settings.mcp_path.startswith("/") else f"/{self.settings.mcp_path}"
            local_url = f"http://{self.settings.local_host()}:{self.settings.server_port}{path}"
            return ConnectionIdentity(
                provider_id=PROVIDER_NONE,
                is_public_url=False,
                public_url="",
                local_url=local_url,
                private_tunnel_id="",
                oauth_issuer="",
                oauth_resource_url="",
                is_ephemeral=False,
                supports_sse=False,
            )
        prov = self.connections.get(self.active_provider)
        if self.active_provider == PROVIDER_CF_QUICK:
            runtime_url = self._quick_url
        elif self.active_provider == PROVIDER_CF_NAMED:
            runtime_url = self.settings.public_url or str(prov.export_config().get("public_url") or "")
        else:
            runtime_url = self._runtime_provider_url
        return prov.connection_identity(
            local_host=self.settings.local_host(),
            local_port=self.settings.server_port,
            mcp_path=self.settings.mcp_path,
            runtime_url=runtime_url,
        )

    @property
    def private_tunnel_id(self) -> str:
        return self.connection_identity.private_tunnel_id

    @property
    def public_url(self) -> str:
        """Публичный HTTPS-адрес для клиентов ('' для local_only / none)."""
        return self.connection_identity.public_url

    @property
    def oauth_resource_url(self) -> str:
        """Resource URL для локального OAuth-провайдера (включая local_only)."""
        return self.public_url or self.connection_identity.oauth_resource_url

    @property
    def active_server_oauth_url(self) -> str:
        """OAuth resource URL of the currently running backend, or configured provider URL."""
        if self.server.is_alive() and self._server_url:
            return self._server_url
        return self.oauth_resource_url

    @property
    def oauth_store_path(self) -> Path:
        return user_data_dir() / "oauth" / "connections.sqlite3"

    @property
    def migrated_from_openai_tunnel(self) -> bool:
        return (
            self.settings.migrated_from_provider == REMOVED_PROVIDER_OPENAI
            or self.connections.migrated_from_provider == REMOVED_PROVIDER_OPENAI
        )

    @property
    def migrated_from_local_only(self) -> bool:
        return (
            self.settings.migrated_from_provider == PROVIDER_LOCAL
            or self.connections.migrated_from_provider == PROVIDER_LOCAL
        )

    def has_legacy_openai_secret(self) -> bool:
        return self.connections.has_legacy_openai_secret()

    def purge_legacy_openai_secret(self) -> bool:
        return self.connections.purge_legacy_openai_secret()

    def _sync_named_provider_config(self) -> None:
        named = self.connections.get(PROVIDER_CF_NAMED)
        if isinstance(named, CloudflareNamedProvider):
            state = named.resolve_effective_state(mcp_path=self.settings.mcp_path)
            merged_cfg = dict(named.export_config())
            if state.hostname:
                merged_cfg["hostname"] = state.hostname
            if state.tunnel_id:
                merged_cfg["tunnel_id"] = state.tunnel_id
            if state.zone_name:
                merged_cfg["zone_name"] = state.zone_name
            if state.setup_mode:
                merged_cfg["setup_mode"] = state.setup_mode
            if state.public_url:
                merged_cfg["public_url"] = state.public_url
                if not self.settings.public_url:
                    self.settings.public_url = state.public_url
            elif self.settings.public_url:
                merged_cfg["public_url"] = self.settings.public_url
            merged_cfg["cloudflared_config"] = self.settings.cloudflared_config
            if state.tunnel_token:
                merged_cfg["tunnel_token_ref"] = SecretStore.secret_ref("tunnel", "cloudflare_named_token")
            named.load_config(merged_cfg)
        else:
            named.load_config(
                {
                    "public_url": self.settings.public_url,
                    "cloudflared_config": self.settings.cloudflared_config,
                }
            )

    @property
    def token(self) -> str:
        return self._token

    @property
    def bearer_transport_token(self) -> str:
        return token_store.transport_bearer_token(self._token)

    def url_with_token(self) -> str:
        """Deprecated compatibility helper: never expose owner Bearer in a URL."""
        return self.public_url

    def cloudflared_path(self) -> str | None:
        return resolve_cloudflared(self.settings.cloudflared_path)

    # ------------------------------------------------------------------ свой домен
    def wizard_domain(self) -> domain_state.DomainState:
        """Домен из мастера/ручного токена или сохранённой конфигурации cloudflare_named."""
        state = domain_state.load()
        if state.is_configured:
            return state
        named = self.connections.providers.get(PROVIDER_CF_NAMED)
        if isinstance(named, CloudflareNamedProvider):
            resolved = named.resolve_effective_state(mcp_path=self.settings.mcp_path)
            if resolved.is_configured or resolved.hostname:
                return resolved
        return state

    def uses_wizard_domain(self) -> bool:
        return self.wizard_domain().is_configured

    def has_domain(self) -> bool:
        """Свой домен настроен — мастером, токеном туннеля или вручную (config.yml)."""
        return self.uses_wizard_domain() or self.settings.has_named_tunnel_config()

    # ------------------------------------------------------------------ прокси
    @property
    def proxy_settings(self) -> px.ProxySettings:
        return self._bridge.settings

    @property
    def proxy_enabled(self) -> bool:
        return self._bridge.settings.enabled

    def _proxy_edge_planned(self) -> bool:
        try:
            return bool(self._bridge.settings.edge_targets())
        except ValueError:
            return False

    @property
    def tunnel_protocol(self) -> str:
        """Протокол, с которым реально запускается cloudflared ('' — решает сам cloudflared)."""
        if self._bridge.edge_active or self._proxy_edge_planned():
            return "http2"  # через SOCKS5/HTTP CONNECT идёт только TCP
        return self.settings.tunnel_protocol.strip().lower()

    @property
    def token_storage_error(self) -> str:
        return self._token_storage_error
    def set_token(self, token: str) -> str | None:
        """Сохранить свой токен. Вернёт текст ошибки или None."""
        if not isinstance(token, str) or token == "":
            return "Токен не может быть пустым. Нажмите «Сгенерировать», чтобы получить случайный."
        problem = token_store.problem(token)
        if problem:
            return problem
        if token == self._token:
            return None
        old_transport = self.bearer_transport_token
        try:
            token_store.save(token)
        except OSError as exc:
            return f"Не удалось сохранить токен: {exc}"
        self._token_storage_error = ""
        if self._token:
            self._redactor.unregister(self._token)
        if old_transport:
            self._redactor.unregister(old_transport)
        self._token = token
        new_transport = self.bearer_transport_token
        self._redactor.register(token, allow_short=True)
        self._redactor.register(new_transport, allow_short=True)
        self._logging.register_secret(token)
        if new_transport != token:
            self._logging.register_secret(new_transport)
        self._bind_oauth_owner_token(token)
        self._record_security_audit(
            category="auth",
            event="owner_token_rotated",
            outcome="ok",
            actor="owner",
            reason="Owner token rotated",
        )
        self._logging.info(
            "oauth",
            f"Owner token updated ({token_store.mask(token)}); OAuth tokens invalidated",
            event_code="owner_token_rotated",
        )
        self._log(f"✔ Токен изменён ({token_store.mask(token)}). Обновите его в подключённых клиентах.")
        self.token_changed.emit()
        self._restart_server_only("новый токен")
        return None

    def _bind_oauth_owner_token(self, token: str) -> None:
        url = self.active_server_oauth_url
        if not url:
            return
        try:
            from backend.oauth_store import OAuthStore, canonical_oauth_urls

            issuer, canonical_res = canonical_oauth_urls(url)
            if not issuer:
                return
            store = OAuthStore(self.oauth_store_path, issuer, canonical_res)
            store.bind_owner(token)
        except Exception:  # noqa: BLE001
            pass

    def generate_token(self) -> str | None:
        return self.set_token(token_store.generate())

    def set_public_url(self, value: str) -> str | None:
        """Сменить свой домен (режим named). Пустая строка — убрать. Вернёт текст ошибки или None."""
        if not value.strip():
            url = ""
        else:
            url = normalize_public_url(value, self.settings.mcp_path)
            if not url:
                return "Не похоже на адрес. Пример: mcp.example.com или https://mcp.example.com/mcp"
            host = urlsplit(url).hostname or ""
            if host.endswith(".trycloudflare.com"):
                return "Адреса *.trycloudflare.com временные — выберите режим «Временный адрес»."
            wizard = self.wizard_domain()
            if wizard.is_configured and host != wizard.hostname:
                return (f"Туннель настроен мастером на {wizard.hostname}. Чтобы сменить домен, "
                        "нажмите «Настроить свой домен…» — мастер перенастроит туннель и DNS.")
        if url == self.settings.public_url:
            return None
        self.settings.public_url = url
        if not self._save_settings():
            return "Не удалось сохранить настройки (см. журнал)."
        self._log(f"✔ Публичный адрес: {url}" if url else "Адрес своего домена убран")
        self._warn_if_not_in_config()
        if not self.is_quick:
            self.public_url_changed.emit(self.public_url)
            if url:
                self._restart_if_running("новый адрес")
            elif self._want_running:
                self.stop_all()  # без адреса именованный туннель работать не должен
        return None

    def apply_domain(self, state: domain_state.DomainState) -> str | None:
        """Мастер/ручной ввод настроил домен: сохранить независимо и включить «Свой домен»."""
        url = normalize_public_url(state.hostname, self.settings.mcp_path)
        if not url or not state.is_configured:
            return "Не указан домен или ключ Cloudflare Tunnel Token."
        restart = self._want_running
        if restart:
            self.stop_all()  # stop the previous provider before replacing its identity/ownership flags
        state.public_url = url
        self.settings.public_url = url
        self.settings.tunnel_mode = TUNNEL_NAMED
        self.settings.active_provider = PROVIDER_CF_NAMED
        named_cfg = {
            "hostname": state.hostname,
            "public_url": url,
            "tunnel_id": state.tunnel_id,
            "zone_name": state.zone_name,
            "setup_mode": state.setup_mode or ("api" if state.zone_name else "token"),
            "cloudflared_config": self.settings.cloudflared_config,
            "tunnel_token_ref": SecretStore.secret_ref("tunnel", "cloudflare_named_token"),
        }
        self.connections.get(PROVIDER_CF_NAMED).load_config(named_cfg)
        self.connections.set_active_provider(PROVIDER_CF_NAMED)
        if not self._save_settings():
            return "Не удалось сохранить настройки (см. журнал)."
        self._quick_url = ""
        self._runtime_provider_url = ""
        self._tailscale_active = False
        self._redactor.register(state.tunnel_token)
        self._logging.register_secret(state.tunnel_token)
        self._logging.info(
            "tunnel",
            f"Configured Cloudflare Named Tunnel domain={state.hostname} mode={named_cfg['setup_mode']}",
            event_code="named_domain_configured",
        )
        self._log(f"✔ Свой домен настроен: {url}")
        self.settings_changed.emit()
        self.public_url_changed.emit(self.public_url)
        if restart:
            self._restart_all_pending = True
            self._recompute()
        return None

    def apply_proxy_settings(self, settings: px.ProxySettings) -> None:
        """Вкладка «Прокси» сохранила настройки: применить при следующем запуске туннеля."""
        self._bridge.settings = settings
        self._proxy_hint_shown = False
        if settings.username:
            self._redactor.register(settings.username)
        if settings.password:
            self._redactor.register(settings.password)
        mode_labels = {
            px.PROXY_MODE_NONE: "выключен (без прокси)",
            px.PROXY_MODE_AUTO: "автоматическое определение",
            px.PROXY_MODE_MANUAL: "ручная настройка",
        }
        label = mode_labels.get(settings.mode, settings.mode)
        self._logging.info("proxy", f"Proxy mode applied: {settings.mode}", event_code="proxy_applied")
        self._log(f"Прокси для хостов Cloudflare: {label}")
        self.settings_changed.emit()
        self._restart_if_running("новые настройки прокси")

    def set_tunnel_mode(self, mode: str) -> None:
        if mode not in TUNNEL_MODES:
            return
        provider_id = PROVIDER_CF_NAMED if mode == TUNNEL_NAMED else PROVIDER_CF_QUICK
        self.set_active_provider(provider_id)

    def check_issuer_transition(self, next_provider_id: str) -> IssuerTransitionWarning:
        return self.connections.check_issuer_transition(
            previous_identity=self.connection_identity,
            next_provider_id=next_provider_id,
            local_host=self.settings.local_host(),
            local_port=self.settings.server_port,
            mcp_path=self.settings.mcp_path,
        )

    def set_active_provider(self, provider_id: str) -> None:
        if (
            (provider_id not in ALL_PROVIDERS and provider_id != PROVIDER_LOCAL)
            or provider_id == self.settings.active_provider
        ):
            return
        prev_provider = self.settings.active_provider
        was_running = self._want_running
        if was_running:
            # Cleanly tear down previous transport before switching without touching persisted configs.
            self._halt()
            if prev_provider == PROVIDER_TAILSCALE and self._tailscale_active:
                self._stop_tailscale_async()
                self._tailscale_active = False
            self.tunnel.stop()
            self.connections.ownership.clear_process(prev_provider)
            self.server.stop()

        self.settings.active_provider = provider_id
        self._blocked_reason = ""
        self._previous_origin = ""
        self._url_changed_warning = False
        if provider_id == PROVIDER_CF_NAMED:
            self.settings.tunnel_mode = TUNNEL_NAMED
        elif provider_id == PROVIDER_CF_QUICK:
            self.settings.tunnel_mode = TUNNEL_QUICK
        # Preserve each provider's persisted settings and restore named domain if switching back.
        self._sync_named_provider_config()
        self.connections.set_active_provider(provider_id)
        self._save_settings()
        self._quick_url = ""
        self._runtime_provider_url = ""
        self._tailscale_active = False
        self._logging.info(
            "tunnel",
            f"Switched active transport {prev_provider} -> {provider_id}",
            event_code="provider_switched",
        )
        self._log(f"Активный транспорт: {provider_id}")
        self.settings_changed.emit()
        self.public_url_changed.emit(self.public_url)
        if was_running:
            self._restart_all_pending = True
            self._recompute()

    def set_allow_query_token(self, enabled: bool) -> None:
        if enabled == self.settings.allow_query_token:
            return
        self.settings.allow_query_token = enabled
        self._save_settings()
        self.settings_changed.emit()
        self._restart_if_running("изменены параметры доступа")

    # ================================================================== старт / стоп
    def toggle(self) -> None:
        if self._want_running:
            self.stop_all()
        else:
            self.start_all()

    def start_all(self) -> None:
        if self._want_running:
            return
        if self.server.is_alive() or self.tunnel.is_alive() or self._provider_busy:
            self._restart_all_pending = True
            return
        self._error = False
        self._blocked_reason = ""
        self._want_running = True
        self._run_id += 1
        self._provider_cancel = threading.Event()
        generation = self._run_id
        self._provider_busy = True

        def work() -> None:
            try:
                problems = self.preflight()
            except Exception:
                problems = ["configuration_error"]
            self._provider_result.emit(generation, "preflight", problems)

        self._provider_thread = threading.Thread(target=work, name="connection-provider", daemon=True)
        self._provider_thread.start()
        self._recompute()

    def _launch_all(self) -> None:
        self._diagnosis = None
        self._diagnosing = False
        self._budget.reset()
        self._blocked_reason = ""
        self._last_failure = ""
        self._observations.clear()
        self._bad_health = {SERVER: 0, TUNNEL: 0}
        self._public_bad_count = 0
        self._auth_bad_count = 0
        self._connected_since = None
        self._retry_starting = False
        self._tunnel_grace.stop()
        self._provider_cancel = threading.Event()
        self._quic_hint_shown = False
        self._cancel_hint_shown = False
        self._origin_hint_shown = False
        self._proxy_hint_shown = False
        self._tunnel_log_filter.reset()
        self._set_quick_url("")
        self._runtime_provider_url = ""
        self._tailscale_active = False
        self._set_oauth_emergency_stop(False)
        for secret in self.connections.collect_secret_values():
            self._redactor.register(secret)
        self.health.set_public_endpoint(self.public_url, path_only=self.active_provider == PROVIDER_TAILSCALE)
        self.health.start()
        self._resilience.start()
        self._record_connection("start", "ok")
        if self.active_provider in (PROVIDER_CF_QUICK, PROVIDER_NGROK):
            self._log("Запуск: сначала туннель — жду временный адрес от Cloudflare…")
            self._start_tunnel()
        elif self.active_provider == PROVIDER_TAILSCALE:
            self._start_tunnel()  # obtain/verify the approved identity before starting OAuth backend
        elif self.active_provider == PROVIDER_LOCAL:
            self._log("Запуск локального MCP-сервера (режим Local only, без публичного туннеля)…")
            self.health.check_tunnel = False
            self._start_server()
        else:
            self._log(f"Запуск сервисов ({self.active_provider})…")
            self._start_server()
        self._recompute()

    def stop_all(self) -> None:
        """Неблокирующая остановка (кнопка «Остановить»)."""
        self._restart_all_pending = False
        self._halt()
        self._blocked_reason = ""
        self._record_connection("stop", "ok")
        self._log("Остановка сервисов…")
        if self._tailscale_active:
            self._stop_tailscale_async()
            self._tailscale_active = False
        self.tunnel.stop()
        self.connections.ownership.clear_process(self.active_provider)
        self.server.stop()
        self._recompute()

    def shutdown(self) -> None:
        """Блокирующая остановка — только при выходе из приложения (до 2×3 с)."""
        self._restart_all_pending = False
        self._halt()
        if self._tailscale_active:
            self._stop_tailscale_async()
            self._tailscale_active = False
        self.tunnel.stop_blocking()
        self.connections.ownership.clear_process(self.active_provider)
        self.server.stop_blocking()
        if self._provider_thread is not None and self._provider_thread.is_alive():
            self._provider_thread.join(timeout=20.0)
        self._recompute()

    def preflight(self) -> list[str]:
        """Проверки до старта. Возвращает список блокирующих проблем (пусто = можно)."""
        s = self.settings
        pid = self.active_provider
        problems: list[str] = []

        if not is_frozen() and not (project_root() / "backend" / "server.py").is_file():
            problems.append("Не найден backend/server.py.")

        if self._token_storage_error or not self._token:
            recheck = token_store.load_status()
            if recheck.token:
                self._token = recheck.token
                self._token_storage_error = ""
                self._redactor.register(self._token, allow_short=True)
                if self.bearer_transport_token:
                    self._redactor.register(self.bearer_transport_token, allow_short=True)
            else:
                err_detail = recheck.error or self._token_storage_error or "MCP Owner Token не доступен."
                self._token_storage_error = err_detail
                msg = (
                    f"{err_detail} Восстановите права доступа к папке данных (--repair-acl) или задайте новый "
                    "токен вручную на вкладке «Подключения» → «MCP Owner Token»."
                )
                self._logging.error("oauth", msg, event_code="owner_token_unavailable")
                problems.append(msg)
                return problems

        self._sync_named_provider_config()
        configured_url = self.public_url
        if configured_url and not canonical_public_origin(configured_url):
            problems.append("Invalid public HTTPS origin; credentials, query strings and fragments are not allowed.")

        if pid == PROVIDER_NONE:
            msg = (
                "Транспортный провайдер не выбран. Откройте вкладку «Подключения» и выберите один из "
                "четырёх транспортов (Cloudflare Quick, Cloudflare Named, ngrok или Tailscale Funnel)."
            )
            self._logging.warning("tunnel", msg, event_code="provider_none")
            problems.append(msg)
            return problems

        if pid in (PROVIDER_CF_QUICK, PROVIDER_CF_NAMED):
            if self.cloudflared_path() is None:
                msg = (
                    "cloudflared.exe не найден. Установите его: winget install --id Cloudflare.cloudflared "
                    "(https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) "
                    "или укажите путь в настройках."
                )
                self._logging.error("tunnel", msg, event_code="agent_missing")
                problems.append(msg)
            if pid == PROVIDER_CF_NAMED:
                named = self.connections.get(PROVIDER_CF_NAMED)
                assert isinstance(named, CloudflareNamedProvider)
                code, reason = named.diagnose_issue(mcp_path=s.mcp_path, check_binary=False)
                if code:
                    self._logging.error("tunnel", reason, event_code=code)
                    problems.append(reason)
                else:
                    self._warn_if_not_in_config()
            protocol = s.tunnel_protocol.strip().lower()
            if protocol and protocol not in VALID_PROTOCOLS:
                problems.append(f"tunnel_protocol='{s.tunnel_protocol}' — допустимо: http2, quic, auto или пусто.")

            self._bridge.settings = px.load()
            if self._bridge.settings.enabled:
                for error in self._bridge.settings.validate():
                    msg = f"Прокси: {error}. Исправьте во вкладке «Прокси» или переключите режим «Без прокси»."
                    self._logging.error("proxy", msg, event_code="proxy_invalid")
                    problems.append(msg)

            checks = ((s.local_host(), s.server_port, "MCP-сервера"), ("127.0.0.1", s.metrics_port, "метрик cloudflared"))
            strays = _foreign_cloudflared()
            if strays:
                self._log(f"⚠ Уже запущен cloudflared вне приложения (PID {', '.join(map(str, strays))}).")
        else:
            prov = self.connections.get(pid)
            det = prov.detect()
            if not det.installed:
                msg = det.detail or f"Клиент транспорта {pid} не установлен."
                self._logging.error("tunnel", msg, event_code="agent_missing")
                problems.append(msg)
            for err in prov.validate_config():
                self._logging.error("tunnel", err, event_code="provider_config_invalid")
                problems.append(err)
            if pid == PROVIDER_LOCAL and s.server_host not in ("127.0.0.1", "localhost", "::1"):
                problems.append("В режиме Local only адрес сервера должен быть loopback (127.0.0.1 / localhost / ::1).")
            checks = ((s.local_host(), s.server_port, "MCP-сервера"),)

        for host, port, what in checks:
            owner = _port_owner(host, port)
            if owner:
                msg = f"Порт {port} ({what}) уже занят: {owner}. Закройте старое окно терминала."
                self._logging.error("tunnel", msg, event_code="port_in_use")
                problems.append(msg)

        return problems

    # ================================================================== запуск процессов
    def _server_env(self) -> dict[str, str]:
        import base64

        if self._admin_port <= 0:
            self._admin_port = _allocate_loopback_port()
        s = self.settings
        ident = self.connection_identity
        owner_b64 = base64.b64encode(self._token.encode("utf-8")).decode("ascii")
        return {
            "MCP_SECRET_TOKEN": self.bearer_transport_token,
            "MCP_OWNER_SECRET_B64": owner_b64,
            "MCP_ADMIN_PORT": str(self._admin_port),
            "MCP_ADMIN_TOKEN": self._admin_token,
            "MCP_ACTIVITY_HOOK_TOKEN": self._activity_hook_token,
            "MCP_LANGUAGE": str(getattr(s, "language", "ru") or "ru"),
            "MCP_PUBLIC_URL": ident.oauth_resource_url,
            "MCP_PATH": s.mcp_path,
            "MCP_HOST": "127.0.0.1" if self.active_provider == PROVIDER_LOCAL else s.server_host,
            "MCP_PORT": str(s.server_port),
            "MCP_HEALTH_PATH": s.server_health_path,
            "MCP_ALLOW_QUERY_TOKEN": "0",
            "MCP_ENABLE_ADVANCED": "1" if s.enable_advanced_tools else "0",
            "MCP_ENABLE_EXECUTION": "1" if s.enable_advanced_tools and s.enable_execution_tools else "0",
            "MCP_ENABLE_OAUTH": "1" if s.enable_oauth else "0",
            "MCP_DEFAULT_ACCESS_PROFILE": s.default_access_profile,
            "MCP_OAUTH_STORE_PATH": str(user_data_dir() / "oauth" / "connections.sqlite3"),
            "MCP_GATEWAY_CONFIG_PATH": str(self.gateway_config_path()),
            "MCP_MANAGED_SERVERS_PATH": str(self.managed_servers_path()),
            "MCP_WORKSPACES_CONFIG_PATH": str(self.workspaces_config_path()),
            "MCP_WORKSPACES_HISTORY_DIR": str(self.workspaces_history_dir()),
            "MCP_DESKTOP_POLICY_PATH": str(self.desktop_policy_path()),
            "MCP_EXTENSIONS_DIR": str(self.extensions_dir()),
            "MCP_DEVICES_CONFIG_PATH": str(self.devices_config_path()),
            "MCP_AUTOMATION_DIR": str(self.automation_dir()),
            "MCP_SECRETS_DIR": str(user_data_dir() / "secrets"),
            "MCP_TASKS_DB_PATH": str(self.tasks_db_path()),
            "MCP_TASKS_ARTIFACTS_DIR": str(self.tasks_artifacts_dir()),
            "MCP_SPOOL_DIR": str(self.tasks_spool_dir()),
            "MCP_LOGS_DIR": str(self._logging.base_dir),
            "MCP_SECURITY_AUDIT_PATH": str(self.security_audit_path()),
            "MCP_LOG_LEVEL": s.logging_level,
            "MCP_TRANSPORT_PROVIDER": self.active_provider,
            # Quick Tunnels не поддерживают SSE: отвечаем обычным JSON.
            "MCP_JSON_RESPONSE": "1" if not ident.supports_sse else "0",
        }

    def gateway_config_path(self) -> Path:
        return user_data_dir() / "gateway" / "servers.json"

    def workspaces_config_path(self) -> Path:
        return user_data_dir() / "workspaces" / "workspaces.json"

    def workspaces_history_dir(self) -> Path:
        return user_data_dir() / "workspaces" / "history"

    def desktop_policy_path(self) -> Path:
        return user_data_dir() / "desktop" / "policy.json"

    def extensions_dir(self) -> Path:
        return user_data_dir() / "extensions"

    def devices_config_path(self) -> Path:
        return user_data_dir() / "remote" / "devices.json"

    def automation_dir(self) -> Path:
        from app.paths import automation_dir_path

        return automation_dir_path()

    def managed_servers_path(self) -> Path:
        target = user_data_dir() / "servers" / "managed_servers.json"
        if not target.exists():
            legacy = default_backend_workdir() / "managed_servers.json"
            if legacy.is_file():
                try:
                    from app.core.secret_store import SecretStore
                    from backend.servers.store import ServerConfigStore

                    store = ServerConfigStore(target, secret_store=SecretStore())
                    store.migrate_legacy_file(legacy, create_backup=False)
                except Exception:
                    pass
        return target

    def tasks_data_dir(self) -> Path:
        from app.paths import tasks_data_dir

        return tasks_data_dir()

    def tasks_db_path(self) -> Path:
        from app.paths import tasks_db_path

        return tasks_db_path()

    def tasks_artifacts_dir(self) -> Path:
        return self.tasks_data_dir() / "artifacts"

    def tasks_spool_dir(self) -> Path:
        return self.tasks_data_dir() / "spool"

    def refresh_gateway_secrets(self) -> None:
        from backend.gateway.store import GatewayConfigStore

        try:
            store = GatewayConfigStore(self.gateway_config_path())
            for secret in store.collect_secret_values():
                self._redactor.register(secret)
        except Exception:
            pass

    def refresh_server_secrets(self) -> None:
        from app.core.secret_store import SecretStore
        from backend.servers.store import ServerConfigStore

        try:
            store = ServerConfigStore(self.managed_servers_path(), secret_store=SecretStore())
            for secret in store.collect_secret_values():
                self._redactor.register(secret)
        except Exception:
            pass

    def refresh_workspace_secrets(self) -> None:
        from app.core.secret_store import SecretStore
        from backend.workspaces.store import WorkspaceStore

        try:
            store = WorkspaceStore(self.workspaces_config_path(), secret_store=SecretStore())
            for secret in store.collect_secret_values():
                self._redactor.register(secret)
        except Exception:
            pass

    def refresh_extension_secrets(self) -> None:
        from app.core.secret_store import SecretStore
        from backend.extensions.store import ExtensionStore

        try:
            store = ExtensionStore(self.extensions_dir(), secret_store=SecretStore())
            for secret in store.collect_secret_values():
                self._redactor.register(secret)
        except Exception:
            pass

    def refresh_remote_secrets(self) -> None:
        from app.core.secret_store import SecretStore
        from backend.remote.store import DeviceStore

        try:
            store = DeviceStore(self.devices_config_path(), secret_store=SecretStore())
            for secret in store.collect_secret_values():
                self._redactor.register(secret)
        except Exception:
            pass

    def is_backend_running(self) -> bool:
        return self.server.is_alive()

    def admin_client(self) -> LocalAdminClient | None:
        if not self.server.is_alive() or self._admin_port <= 0:
            return None
        return LocalAdminClient(
            port=self._admin_port,
            token=self._admin_token,
            hook_token=self._activity_hook_token,
        )


    def _start_server(self) -> None:
        if (not self._want_running or self._blocked_reason or self._budget.exhausted or self.server.is_alive()
                or not self.oauth_resource_url):
            return
        # A probe sent before a same-origin restart must not mark its successor healthy.
        self._observations.clear()
        check_tunnel = self.health.check_tunnel
        self.health.stop()
        self.health.check_tunnel = check_tunnel
        self.health.start()
        self.refresh_gateway_secrets()
        self.refresh_server_secrets()
        self.refresh_workspace_secrets()
        self.refresh_extension_secrets()
        self.refresh_remote_secrets()
        program, args = backend_command()
        workdir = self.settings.backend_workdir or str(default_backend_workdir())
        Path(workdir).mkdir(parents=True, exist_ok=True)
        self._admin_port = _allocate_loopback_port()
        env = self._server_env()
        self._server_url = env["MCP_PUBLIC_URL"]
        self.server.start(program, args, workdir=workdir, env=env)
        self._server_wait.start(SERVER_READY_TIMEOUT_MS)

    def tunnel_args(self) -> list[str]:
        """Аргументы cloudflared. Все флаги — уровня `tunnel`, поэтому стоят ДО `run`.

        Мастер: свой config.yml не нужен (ingress хранится в Cloudflare), поэтому, как и для
        временного адреса, передаём нейтральный конфиг — иначе cloudflared подхватит
        ~/.cloudflared/config.yml от ручной настройки.
        """
        s = self.settings
        wizard = not self.is_quick and self.uses_wizard_domain()
        if self.is_quick or wizard:
            config = _quick_tunnel_config()
        else:
            config = Path(s.cloudflared_config).expanduser()
        args = [
            "tunnel",
            "--no-autoupdate",                          # обновления — наша забота, не процесса
            "--config", str(config),
            "--metrics", f"127.0.0.1:{s.metrics_port}",  # для /ready
        ]
        protocol = self.tunnel_protocol
        if protocol:
            # http2 = TCP вместо QUIC/UDP 7844, который режет провайдер (и единственный вариант через прокси).
            args += ["--protocol", protocol]
        args += self._bridge.cloudflared_args(self.is_quick)  # --edge … / --quick-service …
        if self.is_quick:
            args += ["--url", f"http://{s.local_host()}:{s.server_port}"]
        else:
            args.append("run")  # мастер: туннель по TUNNEL_TOKEN; вручную: имя/UUID из config.yml
        return args

    def _tunnel_env(self) -> dict[str, str]:
        """Ключ туннеля из мастера — переменной окружения (`--token` читает TUNNEL_TOKEN)."""
        if self.is_quick:
            return {}
        wizard = self.wizard_domain()
        return {"TUNNEL_TOKEN": wizard.tunnel_token} if wizard.is_configured else {}

    def _start_tunnel(self) -> None:
        if not self._want_running or self._blocked_reason or self._budget.exhausted:
            return
        pid = self.active_provider
        if pid == PROVIDER_LOCAL:
            self.health.check_tunnel = False
            return
        if pid == PROVIDER_TAILSCALE:
            self.health.check_tunnel = False
            if not self._provider_busy:
                self._run_provider_operation("start")
            return
        if pid == PROVIDER_NGROK:
            self.health.check_tunnel = False
            if not self.tunnel.is_alive():
                self._run_provider_operation("prepare")
            return

        if self.tunnel.is_alive():
            return  # мосты нельзя пересоздавать под живым процессом
        exe = self.cloudflared_path()
        if exe is None:
            self._log("✖ cloudflared.exe не найден")
            self._fail()
            return
        self._bridge.settings = px.load()
        try:
            self._bridge.start()
        except (ValueError, OSError) as exc:
            self._log(f"✖ Прокси: {exc}. Исправьте во вкладке «Прокси» или выключите прокси.")
            self._fail()
            return
        configured = self.settings.tunnel_protocol.strip().lower()
        if self._bridge.edge_active and configured not in ("", "http2") and not self._proxy_hint_shown:
            self._proxy_hint_shown = True
            self._log(f"⚠ Через прокси туннель работает только по HTTP/2 — tunnel_protocol={configured} "
                      "из settings.json сейчас не применяется.")
        self._provision_failed = False
        if self.active_provider == PROVIDER_CF_NAMED and self.public_url:
            self.health.set_public_endpoint(self.public_url, path_only=False)
        self.tunnel.start(exe, self.tunnel_args(), env=self._tunnel_env())
        self.health.check_tunnel = True
        self._tunnel_grace.start(TUNNEL_STARTUP_GRACE_MS)
        if self.is_quick and not self._quick_url:
            self._quick_wait.start(QUICK_URL_TIMEOUT_MS)

    def _prepare_ngrok(self):
        from dataclasses import replace

        prov = self.connections.get(PROVIDER_NGROK)
        spec = prov.build_launch_spec(local_host=self.settings.local_host(), local_port=self.settings.server_port,
                                      mcp_path=self.settings.mcp_path)
        if spec is None:
            return None, "agent_missing"
        proxy_cfg = px.load()
        launch_env = dict(spec.env)
        if proxy_cfg.enabled:
            try:
                endpoint = proxy_cfg.resolve_active_endpoint()
            except (ValueError, OSError):
                return None, "configuration_error"
            if endpoint is not None:
                if endpoint.scheme == "http":
                    launch_env["HTTP_PROXY"] = endpoint.url
                    launch_env["HTTPS_PROXY"] = endpoint.url
                else:
                    self._log("⚠ ngrok Agent поддерживает только HTTP-прокси; SOCKS5 не поддерживается.")
        return replace(spec, env=launch_env), ""

    def _poll_external_provider(self) -> None:
        if not self._want_running or self._provider_busy or self._blocked_reason:
            return
        if self.active_provider == PROVIDER_NGROK and self.tunnel.is_alive():
            self._run_provider_operation("poll")
        elif self.active_provider == PROVIDER_TAILSCALE and self._tailscale_active:
            self._run_provider_operation("check")

    def _run_provider_operation(self, operation: str) -> None:
        if self._provider_busy:
            return
        provider = self.connections.get(self.active_provider)
        generation, cancel = self._run_id, self._provider_cancel
        host, port, path = self.settings.local_host(), self.settings.server_port, self.settings.mcp_path
        self._provider_busy = True

        def work() -> None:
            result: Any = (False, "cancelled")
            try:
                if isinstance(provider, TailscaleFunnelProvider):
                    if operation == "start":
                        result = provider.start(local_host=host, local_port=port, mcp_path=path, cancel_event=cancel)
                    else:
                        result = provider.check_owned_route(cancel_event=cancel)
                    if cancel.is_set() and operation == "start" and result[0]:
                        provider.stop()  # serialized cleanup before any new generation may use the provider
                        result = (False, "cancelled")
                elif isinstance(provider, NgrokProvider) and not cancel.is_set():
                    if operation == "prepare":
                        result = self._prepare_ngrok()
                    else:
                        url, _warnings = provider.poll_active_endpoint(cancel_event=cancel, local_port=port)
                        result = (bool(url), url or "endpoint_unknown")
            except Exception:  # never expose a CLI command, URL query, credential or exception body
                result = (False, "provider_unavailable")
            self._provider_result.emit(generation, operation, result)

        self._provider_thread = threading.Thread(target=work, name="connection-provider", daemon=True)
        self._provider_thread.start()

    def _stop_tailscale_async(self) -> None:
        if self._provider_busy:
            return  # in-flight start performs its own cancellation cleanup
        provider = self.connections.get(PROVIDER_TAILSCALE)
        generation = self._run_id
        self._provider_busy = True

        def work() -> None:
            try:
                result = provider.stop()
            except Exception:
                result = (False, "route_cleanup_failed")
            self._provider_result.emit(generation, "stop", result)

        self._provider_thread = threading.Thread(target=work, name="connection-provider", daemon=True)
        self._provider_thread.start()

    def _on_provider_result(self, generation: int, operation: str, result: Any) -> None:
        self._provider_busy = False
        if operation == "stop":
            if not result[0]:
                self._record_connection("cleanup", "error", "route_cleanup_failed")
            self._recompute()
            return
        if generation != self._run_id or not self._want_running:
            if self.connections.ownership.get_route(PROVIDER_TAILSCALE):
                self._stop_tailscale_async()
            self._recompute()
            return
        if operation == "preflight":
            if result:
                for problem in result:
                    self._log(f"✖ {problem}")
                self._block_recovery("configuration_error")
            else:
                self._launch_all()
            return
        if operation == "prepare":
            spec, error = result
            if not spec:
                self._block_recovery(error)
                return
            self.tunnel.start(spec.program, list(spec.args), workdir=spec.workdir or None, env=spec.env)
            self._external_poll.start()
            return
        ok, value = result
        if "foreign_route" in value:
            value = "foreign_route"
        if ok:
            self._bad_health[TUNNEL] = 0
            if self.active_provider == PROVIDER_TAILSCALE:
                self._tailscale_active = True
                self._external_poll.start()
            else:
                self.tunnel.mark_health(True)
            self._set_runtime_url(value)
        elif value in ("foreign_route", "route_missing", "auth_error", "agent_missing", "configuration_error"):
            self._block_recovery(value)
        elif operation == "start":
            self._schedule_restart(TUNNEL, -1)
        else:
            self._bad_health[TUNNEL] += 1
            if self._bad_health[TUNNEL] >= 3:
                self._schedule_restart(TUNNEL, -1)
        self._recompute()

    def _set_runtime_url(self, url: str) -> None:
        origin = canonical_public_origin(url)
        if not origin:
            self._block_recovery("invalid_origin")
            return
        full = origin + self.settings.mcp_path
        previous = self._previous_origin
        self._previous_origin = origin
        if previous and previous != origin:
            self._url_changed_warning = True
            self._record_connection("url_changed", "warn", "reauthorization_required")
        if full == self._runtime_provider_url and (not self.is_quick or full == self._quick_url):
            return
        self._runtime_provider_url = full
        if self.is_quick:
            self._quick_url = full
        self._observations.pop("public", None)
        self._observations.pop("auth", None)
        self.health.set_public_endpoint(full, path_only=self.active_provider == PROVIDER_TAILSCALE)
        self.public_url_changed.emit(self.public_url)
        if self.server.is_alive() and self._server_url != self.oauth_resource_url:
            self._restart_server_only("public_origin_changed")
        elif not self.server.is_alive() and not self._retry_timer.isActive():
            self._start_server()

    def _retry_due(self) -> None:
        if self._retry_generation != self._run_id or not self._want_running:
            return
        remaining = (self._budget.deadline or 0) - time.monotonic()
        if remaining > 0:
            self._retry_timer.start(max(1, int(remaining * 1000)))
            return
        name, self._retry_component = self._retry_component, ""
        self._budget.deadline = None
        if name:
            self._restart(name)

    def _restart(self, name: str) -> None:
        if not self._want_running or self._budget.exhausted or self._blocked_reason:
            return
        proc = self._procs[name]
        if (
            not (self.active_provider == PROVIDER_TAILSCALE and name == TUNNEL)
            and proc.is_alive()
            and proc.state == ProcState.RUNNING
            and self._bad_health.get(name, 0) == 0
        ):
            # Component recovered on its own before the backoff timer fired; do not kill it.
            self._retry_starting = False
            self.health.probe_public_now()
            self._recompute()
            return
        self._retry_starting = True
        self._record_connection("retry", "warn", name)
        if self.active_provider == PROVIDER_TAILSCALE and name == TUNNEL:
            # Recovery only revalidates the previously owned route. Never provisions a new one.
            self._run_provider_operation("check")
        elif proc.is_alive():
            self._recovery_component_pending = name
            if name == SERVER:
                self._server_wait.stop()
            proc.stop()
        elif name == SERVER:
            self._start_server()
        else:
            self._start_tunnel()
        self._recompute()

    def _restart_server_only(self, reason: str) -> None:
        """Перезапустить только MCP-сервер, сохраняя активный туннель и публичный адрес."""
        if not self._want_running:
            return
        if not self.server.is_alive():
            if not self._retry_timer.isActive():
                self._start_server()
            return
        self._log(f"↻ Перезапуск MCP-сервера: {reason}")
        self._server_restart_pending = True
        self._server_wait.stop()
        self.server.stop()

    def _restart_if_running(self, reason: str) -> None:
        """Новые настройки применяются только при старте: остановить и запустить снова."""
        if not self._want_running:
            return
        self._log(f"↻ Перезапуск сервисов: {reason}")
        self.stop_all()
        self._restart_all_pending = True
        self._recompute()

    # ================================================================== диагностика сети
    def _begin_diagnosis(self) -> None:
        """cloudflared не получил временный адрес: выяснить, где обрывается связь.

        Пока идёт проверка (до ~40 с, в фоновом потоке), перезапуски на паузе.
        Нет связи — остановка с объяснением; связь есть — обычные перезапуски.
        """
        self._diagnosing = True
        self._quick_wait.stop()
        self._log("⚠ Cloudflare не выдал временный адрес (нет ответа от api.trycloudflare.com). "
                  "Проверяю связь с Cloudflare…")
        run_id = self._run_id

        def work() -> None:
            try:
                result = diagnose_quick_tunnel()
            except Exception as exc:  # noqa: BLE001 — диагностика не должна ронять приложение
                result = Diagnosis(True, f"Проверка связи не удалась: {exc}")
            self._diagnosis_ready.emit(run_id, result)

        threading.Thread(target=work, name="netcheck", daemon=True).start()
        self._recompute()

    def _on_diagnosis(self, run_id: int, diagnosis: Diagnosis) -> None:
        if run_id != self._run_id or not self._want_running or not self._diagnosing:
            return  # пользователь уже остановил или перезапустил
        self._diagnosing = False
        self._diagnosis = diagnosis
        self._log(("⚠ " if diagnosis.reachable else "✖ ") + diagnosis.summary)
        for tip in diagnosis.advice:
            self._log(f"   • {tip}")
        if not diagnosis.reachable:
            self._log("✖ Временный адрес с этой сетью не получить — останавливаю. "
                      "Исправьте связь или включите прокси во вкладке «Прокси» и нажмите «Запустить» снова.")
            self._fail()
            return
        self._schedule_restart(TUNNEL, 1)

    # ================================================================== слоты
    def _forward_log(self, name: str, line: str) -> None:
        if name == SERVER and self._health_log_marker in line:
            return  # свои же проверки раз в 2 с не засоряют лог
        safe_line = self.redact_text(line)
        if name == TUNNEL:
            if self.active_provider != PROVIDER_NGROK:
                tunnel_ok = self.tunnel.state == ProcState.RUNNING and self._bad_health.get(TUNNEL, 0) == 0
                decision = self._tunnel_log_filter.process(safe_line, tunnel_healthy=tunnel_ok)
                # Always keep the redacted raw line in persistent tunnel.log; filter noisy repeats from GUI only.
                self._logging.log("tunnel", decision.persist_level, safe_line, event_code="tunnel_stdout")
                if not decision.suppress_raw:
                    self.log_line.emit(name, safe_line)
                elif decision.display_line:
                    self.log_line.emit(name, decision.display_line)
            else:
                self.log_line.emit(name, safe_line)
                self._logging.log("tunnel", infer_level(safe_line), safe_line, event_code="tunnel_stdout")
        else:
            self.log_line.emit(name, safe_line)
            if name == SERVER and " | backend " not in safe_line:
                self._logging.log("backend", infer_level(safe_line), safe_line, event_code="backend_stdout")
        if name != TUNNEL:
            return
        if self.active_provider == PROVIDER_NGROK:
            ngrok_err = parse_ngrok_log_line(line)
            if ngrok_err:
                self._log(f"✖ ngrok: {self._redactor.redact_text(ngrok_err)}")
                if any(marker in ngrok_err.lower() for marker in ("auth", "token", "err_ngrok_105", "err_ngrok_107", "err_ngrok_4018")):
                    self._block_recovery("auth_error")
            return
        low = line.lower()
        if self._want_running and any(marker in low for marker in ("invalid tunnel secret", "unauthorized", "token is invalid", "token has expired")):
            self._block_recovery("auth_error")
        # Preserve raw cloudflared error lines. Provide one contextual hint
        # per kind; canceled requests and actual origin failures are different.
        issue = classify_tunnel_error(line)
        event = classify_tunnel_event(line)
        if issue == "request_canceled" and not self._cancel_hint_shown:
            self._cancel_hint_shown = True
            if self.server.is_alive() and self.tunnel.is_alive() and self._want_running:
                self._log(
                    "ℹ cloudflared: отменён отдельный HTTP/SSE-запрос. "
                    "Сервер и туннель продолжают работать; отмена не равна сбою. "
                    "Если клиент не подключается, проверьте локальный и публичный /health."
                )
            else:
                self._log(
                    "⚠ cloudflared: запрос отменён, при этом сервер или туннель "
                    "не работает. Проверьте состояние сервисов и /health."
                )
        elif issue == "origin_unreachable" and not self._origin_hint_shown:
            self._origin_hint_shown = True
            self._log(
                "✖ cloudflared не может подключиться к локальному MCP-серверу. "
                f"Проверьте http://127.0.0.1:{self.settings.server_port}"
                f"{self.settings.server_health_path}, порт и журнал сервера."
            )
        elif event is not None and event.category == "rate_limited":
            self._log(f"⚠ {event.detail}")
        if self.is_quick and self._want_running:
            match = QUICK_URL_RE.search(line)
            if match:
                self._on_quick_url(match.group(0).lower())
            elif any(marker in low for marker in QUICK_PROVISION_ERRORS):
                self._provision_failed = True
        # Подсказка про QUIC нужна, только если мы сами его используем. При http2
        # cloudflared всё равно проверяет UDP и пишет «QUIC connection failed» — это норма.
        protocol = self.tunnel_protocol
        if (protocol != "http2" and not self._quic_hint_shown
                and "quic" in low and "failed" in low):
            self._quic_hint_shown = True
            self._log("⚠ QUIC (UDP 7844) не проходит. Укажите \"tunnel_protocol\": \"http2\" в settings.json "
                      "и уберите protocol: quic из config.yml.")

    def _on_quick_url(self, origin: str) -> None:
        if not self._want_running or not self.is_quick or self._blocked_reason:
            return
        canonical = canonical_public_origin(origin)
        if not canonical or not (urlsplit(canonical).hostname or "").endswith(".trycloudflare.com"):
            self._block_recovery("invalid_origin")
            return
        self._quick_wait.stop()
        self._set_runtime_url(canonical)
        self._recompute()

    def _on_quick_url_timeout(self) -> None:
        if self._want_running and self.is_quick and not self._quick_url and not self._diagnosing:
            self._log(f"✖ Cloudflare не выдал временный адрес за {QUICK_URL_TIMEOUT_MS // 1000} с. "
                      "trycloudflare.com иногда ограничивает выдачу — попробуйте позже "
                      f"или подключите свой домен. {DOMAIN_GUIDE_HINT}")
            self._schedule_restart(TUNNEL, 0)

    def _on_server_health(self, ok: bool) -> None:
        if not self._want_running or self._blocked_reason:
            return
        if ok and self.server.is_alive():
            was_running = self.server.state == ProcState.RUNNING
            self.server.mark_health(True)
            self._server_wait.stop()
            self._bad_health[SERVER] = 0
            if self._retry_timer.isActive() and self._retry_component == SERVER:
                self._retry_timer.stop()
                self._retry_component = ""
                self._budget.deadline = None
                self._retry_starting = False
            elif (
                self._retry_starting
                and not self._recovery_component_pending
                and not self._retry_timer.isActive()
                and (self.active_provider == PROVIDER_LOCAL or self.tunnel.state == ProcState.RUNNING or self._tailscale_active)
            ):
                self._retry_starting = False
            if self.active_provider != PROVIDER_LOCAL and not self._retry_timer.isActive() and not self._budget.exhausted:
                if self.active_provider == PROVIDER_TAILSCALE:
                    if not self._tailscale_active:
                        self._start_tunnel()
                elif not self.is_quick and not self.tunnel.is_alive():
                    self._start_tunnel()
                elif not was_running and self.public_url and not (self._fresh_ok("public", time.monotonic()) and self._fresh_ok("auth", time.monotonic())):
                    self.health.probe_public_now()
        elif self.server.is_alive() and not self._server_wait.isActive():
            self._bad_health[SERVER] += 1
            if self._bad_health[SERVER] >= HEALTH_DEGRADE_THRESHOLD:
                self.server.mark_health(False)
            if self._bad_health[SERVER] >= HEALTH_RESTART_THRESHOLD:
                self._schedule_restart(SERVER, 0)
        elif not self.server.is_alive():
            self.server.mark_health(False)
        self._recompute()

    def _on_tunnel_health(self, ok: bool) -> None:
        if not self._want_running or self._blocked_reason:
            return
        if ok:
            self._bad_health[TUNNEL] = 0
            self._tunnel_grace.stop()
            self.tunnel.mark_health(True)
            if self._retry_timer.isActive() and self._retry_component == TUNNEL:
                self._retry_timer.stop()
                self._retry_component = ""
                self._budget.deadline = None
                self._retry_starting = False
            elif (
                self._retry_starting
                and not self._recovery_component_pending
                and not self._retry_timer.isActive()
                and self.server.state == ProcState.RUNNING
            ):
                self._retry_starting = False
            if self.active_provider == PROVIDER_CF_NAMED and self.public_url:
                self.health.set_public_endpoint(self.public_url, path_only=False)
                if not self._fresh_ok("public", time.monotonic()):
                    self.health.probe_public_now()
        elif self.tunnel.is_alive() and not self._quick_wait.isActive() and not self._tunnel_grace.isActive():
            self._bad_health[TUNNEL] += 1
            if self._bad_health[TUNNEL] >= HEALTH_DEGRADE_THRESHOLD:
                self.tunnel.mark_health(False)
            if self._bad_health[TUNNEL] >= HEALTH_RESTART_THRESHOLD and self._network_online is not False:
                self._schedule_restart(TUNNEL, 0)
        elif not self.tunnel.is_alive():
            self.tunnel.mark_health(False)
        self._tunnel_log_filter.observe_health(
            self.tunnel.state == ProcState.RUNNING and self._bad_health.get(TUNNEL, 0) == 0
        )
        self._recompute()

    def _on_health_observation(self, observation: HealthObservation) -> None:
        if not self._want_running:
            return
        if observation.target in ("public", "auth"):
            if not observation.ok:
                self._last_failure = observation.outcome
                # Endpoint failure alone is not proof the owned daemon needs a restart.
                if observation.outcome in ("tls_error", "redirect_refused", "auth_error"):
                    self._observations[observation.target] = observation
                    self._block_recovery(observation.outcome)
                    return
                now = observation.checked_at or time.monotonic()
                prev = self._observations.get(observation.target)
                fresh_window = AUTH_FRESH_S if observation.target == "auth" else PUBLIC_FRESH_S
                if observation.target == "public":
                    self._public_bad_count += 1
                    bad_count = self._public_bad_count
                else:
                    self._auth_bad_count += 1
                    bad_count = self._auth_bad_count
                # Require consecutive transient failures before degrading a confirmed healthy endpoint.
                if prev is not None and prev.ok and (now - prev.checked_at) <= fresh_window and bad_count < 2:
                    self._recompute()
                    return
            else:
                if observation.target == "public":
                    self._public_bad_count = 0
                else:
                    self._auth_bad_count = 0
                if self._last_failure in ("dns_error", "timeout", "connect_error", "http_error", "response_too_large"):
                    self._last_failure = ""
        self._observations[observation.target] = observation
        self._recompute()

    def _on_server_ready_timeout(self) -> None:
        if self._want_running and self.server.state != ProcState.RUNNING:
            self._schedule_restart(SERVER, 0)

    def _on_exited(self, name: str, exit_code: int, expected: bool) -> None:
        if name == TUNNEL:
            self.connections.ownership.clear_process(self.active_provider)
            self._quick_wait.stop()
            self._tunnel_grace.stop()
            self._bad_health[TUNNEL] = 0
            self._public_bad_count = 0
            self._auth_bad_count = 0
            self._observations.pop("provider", None)
            self._observations.pop("public", None)
            self._observations.pop("auth", None)
            self.health.set_public_endpoint("")
            if self.is_quick:
                self._set_quick_url("")
            elif self.active_provider == PROVIDER_NGROK:
                self._runtime_provider_url = ""
                self.public_url_changed.emit("")
        else:
            self._server_wait.stop()
            self._observations.pop("local", None)
        if expected and self._want_running and name == self._recovery_component_pending:
            self._recovery_component_pending = ""
            if name == SERVER:
                self._start_server()
            else:
                self._start_tunnel()
        elif name == SERVER and expected and self._server_restart_pending:
            self._server_restart_pending = False
            if self._want_running and not self._budget.exhausted and not self._blocked_reason:
                self._start_server()
        elif not expected and self._want_running:
            self._schedule_restart(name, exit_code)
        self._recompute()

    def _schedule_restart(self, name: str, exit_code: int) -> None:
        if not self._want_running or self._blocked_reason or self._budget.exhausted or self._retry_timer.isActive():
            return
        self._connected_since = None
        self._bad_health[name] = 0
        self._failure_count += 1
        self._last_failure = f"{name}_unhealthy" if exit_code == 0 else f"{name}_failed"
        self._record_connection("failure", "error", self._last_failure)
        if not self.settings.auto_restart:
            self._block_recovery("recovery_disabled")
            return
        delay = self._budget.reserve(time.monotonic())
        if delay is None:
            self._retry_starting = False
            self._last_failure = "retry_budget_exhausted"
            self._record_connection("exhausted", "error", self._last_failure)
            self._recompute()
            return
        self._retry_component = name
        self._retry_generation = self._run_id
        self._retry_timer.start(max(1, int(round(delay * 1000))))
        self._recompute()

    def _on_process_started(self, name: str, identity: object) -> None:
        if name == TUNNEL and self.tunnel.pid and identity is not None:
            self.connections.ownership.record_process(self.active_provider, self.tunnel.pid)

    def _on_proc_state(self, name: str, state: ProcState) -> None:
        if name == TUNNEL:
            self._tunnel_log_filter.observe_health(
                state == ProcState.RUNNING and self._bad_health.get(TUNNEL, 0) == 0
            )
        if state == ProcState.RUNNING:
            self._log("✔ Сервер отвечает" if name == SERVER else f"✔ Транспорт подключён ({self.active_provider})")
        self.service_state_changed.emit(name, state)
        self._recompute()

    # ================================================================== helpers
    def _load_or_create_token(self) -> str:
        status = token_store.load_status()
        if status.token:
            self._token_storage_error = ""
            return status.token
        if status.exists_on_disk or status.error:
            # Never silently regenerate or overwrite an existing owner token on read/ACL failure:
            # doing so would trigger OAuthStore.bind_owner() and wipe saved client permissions.
            self._token_storage_error = status.error or "Не удалось прочитать сохранённый MCP Owner Token."
            self._logging.error(
                "oauth",
                f"Refusing to overwrite unreadable persisted owner token: {self._token_storage_error}",
                event_code="owner_token_read_failed",
            )
            err_note = f"✖ {self._token_storage_error}"
            QTimer.singleShot(0, lambda: self._log(err_note))
            return ""
        # Первый запуск: если токен уже задан переменной окружения, берём его —
        # иначе уже подключённые Notion/ChatGPT потеряли бы доступ.
        env_token = os.environ.get("MCP_SECRET_TOKEN", "").strip()
        if env_token and not any(ch.isspace() for ch in env_token):
            token, origin = env_token, "взят из переменной MCP_SECRET_TOKEN"
        else:
            token, origin = token_store.generate(), "сгенерирован новый — скопируйте его в клиенты"
        try:
            token_store.save(token)
            self._token_storage_error = ""
            note = f"Токен доступа {origin} ({token_store.mask(token)})"
        except OSError as exc:
            self._token_storage_error = f"Не удалось сохранить MCP Owner Token ({exc})."
            note = f"✖ {self._token_storage_error}"
            QTimer.singleShot(0, lambda: self._log(note))
            return ""
        QTimer.singleShot(0, lambda: self._log(note))  # окно ещё не подписалось на лог
        return token

    def _set_quick_url(self, url: str) -> None:
        if url != self._quick_url:
            self._quick_url = url
            if self.is_quick:
                self.public_url_changed.emit(url)

    def _warn_if_not_in_config(self) -> None:
        """Адрес из приложения не меняет DNS: hostname должен быть в ingress config.yml."""
        if self.uses_wizard_domain():
            return  # ingress и DNS настроил мастер, config.yml не используется
        host = urlsplit(self.settings.public_url).hostname or ""
        hosts = _config_hostnames(Path(self.settings.cloudflared_config).expanduser())
        if host and hosts and not any(fnmatch.fnmatch(host, pattern) for pattern in hosts):
            self._log(
                f"⚠ {host} нет в ingress config.yml ({', '.join(hosts)}). Добавьте hostname в config.yml "
                f"и выполните: cloudflared tunnel route dns <имя-туннеля> {host}"
            )

    def _save_settings(self) -> bool:
        try:
            self.settings.save()
            return True
        except OSError as exc:
            self._log(f"✖ Не удалось сохранить настройки: {exc}")
            return False

    def _halt(self) -> None:
        self._want_running = False
        self._run_id += 1
        self._provider_cancel.set()
        self._server_restart_pending = False
        self._recovery_component_pending = ""
        self._retry_component = ""
        self._retry_starting = False
        self._budget.deadline = None
        self._connected_since = None
        self._observations.clear()
        self._bad_health = {SERVER: 0, TUNNEL: 0}
        self._public_bad_count = 0
        self._auth_bad_count = 0
        self._diagnosing = False
        self._server_wait.stop()
        self._quick_wait.stop()
        self._tunnel_grace.stop()
        self._external_poll.stop()
        self._retry_timer.stop()
        self.health.stop()
        self._resilience.stop()
        self._recovery_timer.stop()
        self._bridge.stop()

    def _on_system_resumed(self, gap_seconds: float) -> None:
        if not self._want_running:
            return
        self._record_connection("resume_hint", "warn")
        self.health.probe_now()
        self._recovery_grace_generation = self._run_id
        if not self._recovery_timer.isActive():
            self._recovery_timer.start()

    def _on_network_state(self, online: bool | None) -> None:
        self._network_online = online
        self._recompute()

    def _on_network_changed(self, summary: str) -> None:
        if not self._want_running:
            return
        self._record_connection("network_changed", "warn", summary)
        self.health.probe_now()
        self._recovery_grace_generation = self._run_id
        if not self._recovery_timer.isActive():
            self._recovery_timer.start()

    def _on_recovery_grace_timeout(self) -> None:
        if not self._want_running or self._recovery_grace_generation != self._run_id:
            return
        # A network/clock hint is not proof that a process needs restarting.
        self.health.probe_now()
        self._poll_external_provider()
        self._recompute()

    def security_audit_path(self) -> Path:
        from backend.security_audit import SECURITY_AUDIT_FILENAME

        return self._logging.base_dir / SECURITY_AUDIT_FILENAME

    def _record_security_audit(
        self,
        *,
        category: str,
        event: str,
        outcome: str,
        actor: str = "owner",
        client_id: str = "",
        reason: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        try:
            from backend.security_audit import SecurityAuditStore

            SecurityAuditStore(self.security_audit_path(), redactor=self._redactor).record_event(
                category=category,
                event=event,
                outcome=outcome,
                client_id=client_id,
                actor=actor,
                reason=reason,
                details=details,
            )
        except Exception:  # noqa: BLE001
            pass

    def _set_oauth_emergency_stop(self, active: bool, reason: str = "") -> bool:
        try:
            from backend.oauth_store import OAuthStore, canonical_oauth_urls

            url = self.active_server_oauth_url or OAuthStore.latest_persistent_resource_url(self.oauth_store_path)
            if url:
                issuer, canonical_res = canonical_oauth_urls(url)
                if issuer:
                    OAuthStore(self.oauth_store_path, issuer, canonical_res).set_emergency_stop(
                        active, reason=reason
                    )
                    return True
            if self.oauth_store_path.is_file():
                issuers = OAuthStore(self.oauth_store_path, "", "", read_only=True).list_issuers()
                for iss in issuers:
                    OAuthStore(self.oauth_store_path, iss, iss).set_emergency_stop(active, reason=reason)
                return bool(issuers)
            return False
        except Exception:  # noqa: BLE001
            return False

    def emergency_stop(self, reason: str = "Аварийная остановка владельцем") -> dict:
        """Немедленно заблокировать новые вызовы и остановить контролируемые процессы."""
        clean_reason = self.redact_text(reason or "Аварийная остановка владельцем")
        adm = self.admin_client()
        oauth_flagged = False
        if adm is not None:
            try:
                adm.security_set_emergency_stop(True, reason=clean_reason, timeout=2.0)
                oauth_flagged = True
            except Exception:  # noqa: BLE001
                oauth_flagged = False
        if not oauth_flagged:
            oauth_flagged = self._set_oauth_emergency_stop(True, reason=clean_reason)
        try:
            from backend.desktop.models import DesktopPolicyStore

            DesktopPolicyStore(self.desktop_policy_path()).set_emergency_stop(True, reason=clean_reason)
        except Exception:  # noqa: BLE001
            pass
        self._record_security_audit(
            category="emergency",
            event="emergency_stop_triggered",
            outcome="warn",
            actor="owner",
            reason=clean_reason,
            details={"active": True, "stopped_services": ["tunnel", "server"]},
        )
        self._restart_all_pending = False
        self._log(f"🛑 АВАРИЙНАЯ ОСТАНОВКА: {clean_reason}")
        self.stop_all()
        return {
            "stopped_services": ["tunnel", "server"],
            "oauth_emergency_flag_set": oauth_flagged,
            "reason": clean_reason,
            "warning": (
                "Новые вызовы OAuth-инструментов заблокированы, а контролируемые сервисы "
                "остановлены. Независимые GUI-программы или внешние процессы, запущенные "
                "отдельно, не могут быть гарантированно остановлены автоматически."
            ),
        }

    def clear_emergency_stop(self) -> None:
        adm = self.admin_client()
        if adm is not None:
            try:
                adm.security_set_emergency_stop(False, reason="Cleared by owner", timeout=2.0)
            except Exception:  # noqa: BLE001
                self._set_oauth_emergency_stop(False)
        else:
            self._set_oauth_emergency_stop(False)
        try:
            from backend.desktop.models import DesktopPolicyStore

            DesktopPolicyStore(self.desktop_policy_path()).set_emergency_stop(False)
        except Exception:  # noqa: BLE001
            pass
        self._record_security_audit(
            category="emergency",
            event="emergency_stop_cleared",
            outcome="ok",
            actor="owner",
            reason="Emergency stop cleared by owner",
            details={"active": False},
        )

    def redact_text(self, text: str) -> str:
        wizard = self.wizard_domain()
        if wizard.tunnel_token:
            self._redactor.register(wizard.tunnel_token)
        if self._token:
            self._redactor.register(self._token)
        for secret in self.connections.collect_secret_values():
            self._redactor.register(secret)
        return self._redactor.redact_text(text)

    def _block_recovery(self, reason: str) -> None:
        self._blocked_reason = reason
        self._last_failure = reason
        self._retry_timer.stop()
        self._retry_component = ""
        self._budget.deadline = None
        self._retry_starting = False
        self._record_connection("blocked", "error", reason)
        self._recompute()

    def set_recovery_enabled(self, enabled: bool) -> None:
        old = self.settings.auto_restart
        self.settings.auto_restart = bool(enabled)
        if not self._save_settings():
            self.settings.auto_restart = old
            self.recovery_changed.emit()
            return
        if not enabled:
            self._retry_timer.stop()
            self._retry_component = ""
            self._budget.deadline = None
        # Enabling cannot restart an explicitly stopped profile or reopen an exhausted circuit.
        self.settings_changed.emit()
        self._recompute()

    def retry_connection(self) -> None:
        if not self._want_running:
            self.start_all()
            return
        self._run_id += 1
        self._provider_cancel.set()
        self._provider_cancel = threading.Event()
        self._retry_timer.stop()
        self._retry_component = ""
        self._recovery_component_pending = ""
        self._blocked_reason = ""
        self._budget.reset()
        self._record_connection("manual_retry", "ok")
        self.health.stop()
        self.health.check_tunnel = self.active_provider in (PROVIDER_CF_QUICK, PROVIDER_CF_NAMED)
        self.health.start()
        self._observations.clear()
        self.health.probe_now()
        name = SERVER if not self.server.is_alive() else TUNNEL
        if self.active_provider == PROVIDER_LOCAL:
            name = SERVER
        # Manual Retry is an explicit one-shot request even when auto recovery is disabled.
        self._budget.reserve(time.monotonic())
        self._budget.deadline = time.monotonic()
        self._retry_component = name
        self._retry_generation = self._run_id
        self._retry_timer.start(0)
        self._recompute()

    def _record_connection(self, event: str, result: str, reason: str = "") -> None:
        self._history.record(self.active_provider, event, result, reason)
        sig = (self.active_provider, event, result, reason)
        if sig != getattr(self, "_last_conn_log_sig", None):
            self._last_conn_log_sig = sig
            level = "ERROR" if result == "error" else ("WARNING" if result == "warn" else "INFO")
            detail = f" ({reason})" if reason else ""
            try:
                self._logging.log(
                    "tunnel",
                    level,
                    f"Connection {event} [{self.active_provider or 'none'}]: {result}{detail}",
                    event_code=f"conn_{event}",
                )
            except Exception:  # noqa: BLE001
                pass

    def _fresh_ok(self, target: str, now: float) -> bool:
        observation = self._observations.get(target)
        window = AUTH_FRESH_S if target == "auth" else PUBLIC_FRESH_S
        return bool(observation and observation.ok and now - observation.checked_at <= window)

    @property
    def recovery_snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        observation = self._observations.get("public" if self.active_provider != PROVIDER_LOCAL else "local")
        fresh = observation is not None and now - observation.checked_at <= PUBLIC_FRESH_S
        return {
            "state": self._recovery_phase, "provider": self.active_provider,
            "enabled": self.settings.auto_restart, "wanted": self._want_running,
            "reason": self._last_failure, "attempt": self._budget.attempt,
            "max_attempts": self._backoff.max_attempts,
            "next_delay": max(0.0, self._budget.deadline - now) if self._budget.deadline is not None else None,
            "url": self.public_url, "url_changed": self._url_changed_warning,
            "uptime": max(0.0, now - self._connected_since) if self._connected_since is not None else None,
            "latency_ms": observation.latency_ms if fresh and observation.ok else None,
            "stale": observation is not None and not fresh,
            "failures": self._failure_count if self._failure_count else None,
            "components": self.component_states,
            "observations": {
                target: (
                    obs.outcome
                    if now - obs.checked_at <= (AUTH_FRESH_S if target == "auth" else PUBLIC_FRESH_S)
                    else "stale"
                )
                for target, obs in self._observations.items()
            },
            "history": self._history.rows(), "history_error": self._history.error,
        }

    def _fail(self) -> None:
        self._error = True
        self._blocked_reason = "configuration_error"
        self._restart_all_pending = False
        self.stop_all()
        self._blocked_reason = "configuration_error"
        self._recompute()

    def _recompute(self) -> None:
        if not hasattr(self, "_history"):
            return
        now = time.monotonic()
        local_ok = self.server.state == ProcState.RUNNING and self._fresh_ok("local", now)
        if self.active_provider == PROVIDER_LOCAL:
            provider_ok = True
        elif self.active_provider == PROVIDER_TAILSCALE:
            provider_ok = self._tailscale_active and self._bad_health[TUNNEL] == 0
        else:
            provider_ok = self.tunnel.state == ProcState.RUNNING
        public_ok = (self.active_provider == PROVIDER_LOCAL
                     or self._fresh_ok("public", now) and self._fresh_ok("auth", now))
        healthy = local_ok and provider_ok and public_ok and self._want_running and not self._blocked_reason
        self._budget.observe_healthy(healthy, now)
        if healthy:
            if self._connected_since is None:
                self._connected_since = now
            self._retry_starting = False
            self._retry_timer.stop()
            self._retry_component = ""
            self._budget.deadline = None
        else:
            self._connected_since = None
        if self._blocked_reason:
            phase = "blocked"
        elif not self._want_running:
            phase = "stopping" if self.server.is_alive() or self.tunnel.is_alive() or self._provider_busy else "stopped"
        elif self._budget.exhausted:
            phase = "exhausted"
        elif self._retry_timer.isActive():
            phase = "backoff"
        elif self._retry_starting or self._recovery_component_pending:
            phase = "recovering"
        elif healthy:
            phase = "healthy"
        elif self._network_online is False and self.active_provider != PROVIDER_LOCAL:
            phase = "offline"
        elif self.server.is_alive() and self.server.state == ProcState.RUNNING and provider_ok:
            phase = "degraded" if self._observations.get("public") else "unknown"
        else:
            phase = "starting"
        overall = {
            "stopped": Overall.STOPPED,
            "stopping": Overall.STOPPING,
            "healthy": Overall.RUNNING,
            "starting": Overall.STARTING,
            "unknown": Overall.STARTING,
            "exhausted": Overall.ERROR,
            "blocked": Overall.ERROR,
        }.get(phase, Overall.DEGRADED)
        if overall != self._overall:
            self._overall = overall
            self.overall_state_changed.emit(overall)
        if phase != self._recovery_phase:
            self._recovery_phase = phase
            self._record_connection(phase, "ok" if phase in ("stopped", "healthy") else "warn", self._last_failure)
        self.recovery_changed.emit()
        if phase == "stopped" and self._restart_all_pending:
            self._restart_all_pending = False
            generation = self._run_id
            QTimer.singleShot(0, lambda: self.start_all() if generation == self._run_id else None)

    def _log(self, text: str) -> None:
        safe = self.redact_text(text)
        self._logging.log("app", infer_level(safe), safe, event_code="app_event")
        self.log_line.emit(APP, safe)


# ====================================================================== утилиты
def _quick_tunnel_config() -> Path:
    """Нейтральный конфиг (содержимое — QUICK_CONFIG_TEXT): временный адрес и туннель мастера.

    Без явного --config cloudflared подхватит ~/.cloudflared/config.yml со своим
    `tunnel:` и ingress — и временный адрес не получится, а туннель мастера получит чужой ingress.
    """
    path = user_data_dir() / QUICK_CONFIG_FILE
    try:
        current = path.read_text(encoding="utf-8")
    except OSError:
        current = ""
    if current != QUICK_CONFIG_TEXT:
        path.write_text(QUICK_CONFIG_TEXT, encoding="utf-8")
    return path


def _config_hostnames(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return [h.lower() for h in _HOSTNAME_RE.findall(text)]


def _allocate_loopback_port() -> int:
    """Pick an unused ephemeral TCP port on 127.0.0.1 for the local-only Admin API."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _port_owner(host: str, port: int) -> str | None:
    """Если порт занят — вернуть описание владельца, иначе None. Быстро (<300 мс)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.3)
        if sock.connect_ex((host, port)) != 0:
            return None
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.laddr and conn.laddr.port == port and conn.status == psutil.CONN_LISTEN and conn.pid:
                try:
                    return f"{psutil.Process(conn.pid).name()} (PID {conn.pid})"
                except psutil.Error:
                    return f"PID {conn.pid}"
    except psutil.Error:
        pass
    return "неизвестный процесс"


def _foreign_cloudflared() -> list[int]:
    """PID'ы cloudflared, запущенных НЕ нами (вручную в терминале или как служба Windows)."""
    pids = []
    for proc in psutil.process_iter(["name"]):
        if (proc.info.get("name") or "").lower() == "cloudflared.exe":
            pids.append(proc.pid)
    return pids
