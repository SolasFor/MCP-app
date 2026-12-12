"""Настройки приложения: %APPDATA%\\MCPApp\\settings.json.

Без секретов: Bearer-токен живёт в app/core/token_store.py (отдельный файл
с ограниченным доступом), SSH-ключи — у бэкенда.

Новые поля безопасно добавлять: если в старом settings.json их нет,
берётся значение по умолчанию. Неизвестные поля из старых версий игнорируются.

Своего домена по умолчанию нет: режим «Временный адрес», public_url пустой.
Домен пользователь подключает сам — по инструкции «Подключение» → «Как подключить свой
домен» (app/ui/domain_guide.py, docs/custom-domain.md).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from app.paths import user_data_dir

SETTINGS_FILE = "settings.json"

# Режимы туннеля и провайдеры (v0.9.1+)
TUNNEL_NAMED = "named"   # свой домен: config.yml + `cloudflared tunnel run`
TUNNEL_QUICK = "quick"   # временный адрес *.trycloudflare.com: `cloudflared tunnel --url …`
TUNNEL_MODES = (TUNNEL_NAMED, TUNNEL_QUICK)
DEFAULT_TUNNEL_MODE = TUNNEL_QUICK

PROVIDER_CF_QUICK = "cloudflare_quick"
PROVIDER_CF_NAMED = "cloudflare_named"
PROVIDER_NGROK = "ngrok"
PROVIDER_TAILSCALE = "tailscale_funnel"
PROVIDER_LOCAL = "local_only"
PROVIDER_NONE = "none"
REMOVED_PROVIDER_OPENAI = "openai_tunnel"
UI_PROVIDERS = (
    PROVIDER_CF_QUICK,
    PROVIDER_CF_NAMED,
    PROVIDER_NGROK,
    PROVIDER_TAILSCALE,
)
ACTIVE_PROVIDERS = (
    *UI_PROVIDERS,
    PROVIDER_LOCAL,
    PROVIDER_NONE,
)
LOG_LEVEL_NAMES = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
ACCESS_PROFILES = ("safe", "allowlist", "full")
CHART_RANGES = ("3m", "15m", "1h", "6h")
DEFAULT_ACCESS_PROFILE = "allowlist"
ISLAND_DISPLAY_MODES = ("always", "active_only")
ISLAND_STYLES = ("notch", "capsule")
ISLAND_NEON_LEVELS = ("off", "soft", "expressive")
ISLAND_DENSITIES = ("compact", "comfortable")
ISLAND_IDLE_MODES = ("minimal", "server_clients", "active_tasks", "last_result", "extension_widget")
ISLAND_POSITIONS = ("top_center", "top_left", "top_right")
ISLAND_EXPAND_TRIGGERS = ("click", "hover")
ISLAND_SOUND_MODES = ("off", "important", "all")
ISLAND_EVENT_CATEGORIES = (
    "mcp_tools",
    "tasks",
    "clients",
    "connections",
    "devices",
    "agents",
    "extensions",
    "notifications",
)
_PINNED_EXT_PAGE_RE = re.compile(r"^ext:[a-z][a-z0-9_-]{1,47}:[a-z0-9][a-z0-9_-]{0,63}$")
_PINNED_ISLAND_WIDGET_RE = re.compile(r"^ext:[a-z][a-z0-9_-]{1,47}:[a-z0-9][a-z0-9_-]{0,63}$")
_QUICK_ACTION_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,95}$")
_HOTKEY_SPEC_RE = re.compile(
    r"^(?:(?:Ctrl|Alt|Shift|Win)\+){1,3}(?:Space|Tab|Grave|Backslash|F(?:[1-9]|1[0-2])|[A-Z0-9])$"
)
DEFAULT_UI_FONT_FAMILY = ""
DEFAULT_MONO_FONT_FAMILY = ""
DEFAULT_FONT_STYLE = ""
DEFAULT_UI_FONT_SIZE = 13
MIN_UI_FONT_SIZE = 11
MAX_UI_FONT_SIZE = 18
_UNSAFE_FONT_CHARS = set("\"'\\/;{}\r\n\t")


def sanitize_font_family(value: object) -> str:
    """Validate an optional font family name so it cannot inject into Qt stylesheets."""
    if not isinstance(value, str):
        return ""
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 80:
        return ""
    if any(ord(ch) < 32 or ch in _UNSAFE_FONT_CHARS for ch in cleaned):
        return ""
    return cleaned


def sanitize_font_style(value: object) -> str:
    """Validate an optional font style/weight label so it cannot inject into Qt stylesheets."""
    if not isinstance(value, str):
        return ""
    cleaned = " ".join(value.strip().split())
    if not cleaned or len(cleaned) > 48:
        return ""
    if any(ord(ch) < 32 or ch in _UNSAFE_FONT_CHARS or not (ch.isalnum() or ch in " _-") for ch in cleaned):
        return ""
    return cleaned

DEFAULT_MCP_PATH = "/mcp"
DEFAULT_PUBLIC_URL = ""  # своего домена по умолчанию нет
DEFAULT_CLOUDFLARED_CONFIG = str(Path.home() / ".cloudflared" / "config.yml")

# До 0.4.0 здесь стоял адрес автора, и он попадал в settings.json на любой машине.
# Убираем его, если на машине нет своего config.yml, — значит, домен не настраивали.
_LEGACY_DEFAULT_PUBLIC_URLS = ("https://mcp.souron.space/mcp",)


def normalize_mcp_path(value: str) -> str:
    path = (value or "").strip()
    if not path:
        return DEFAULT_MCP_PATH
    if not path.startswith("/"):
        path = "/" + path
    return path.rstrip("/") or DEFAULT_MCP_PATH


def normalize_public_url(value: str, mcp_path: str = DEFAULT_MCP_PATH) -> str:
    """Привести ввод пользователя к каноническому виду; '' — если это не адрес.

        mcp.example.com            -> https://mcp.example.com/mcp
        https://MCP.example.com/   -> https://mcp.example.com/mcp
        https://host/что-угодно    -> https://host/mcp

    Путь всегда равен mcp_path: сервер отвечает только там, и любой другой путь
    в ссылке дал бы клиентам 404.
    """
    raw = (value or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or "@" in parts.netloc:
        return ""
    try:
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:  # неверный порт
        return ""
    if not host or ("." not in host and host != "localhost"):
        return ""
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((parts.scheme, netloc, normalize_mcp_path(mcp_path), "", ""))


@dataclass
class Settings:
    # Сеть
    public_url: str = DEFAULT_PUBLIC_URL  # свой домен (режим named); '' = ещё не настроен
    mcp_path: str = DEFAULT_MCP_PATH      # путь MCP-эндпоинта на сервере
    server_host: str = "127.0.0.1"
    server_port: int = 8000
    server_health_path: str = "/health"  # server.py отвечает тут без токена и без записи в лог
    metrics_port: int = 20241        # cloudflared --metrics -> /ready для индикатора

    # Cloudflare Tunnel и активный транспорт (v0.9.1)
    active_provider: str = PROVIDER_CF_QUICK
    tunnel_mode: str = DEFAULT_TUNNEL_MODE  # quick | named (совместимость с v0.8.5–v0.9.0)
    cloudflared_path: str = ""       # пусто = автопоиск (встроенный в сборку, Program Files, PATH)
    cloudflared_config: str = DEFAULT_CLOUDFLARED_CONFIG  # только для named
    # Протокол связи с Cloudflare: "http2" (TCP) | "quic" (UDP 7844) | "auto".
    # http2 по умолчанию: провайдеры часто блокируют исходящий UDP, и QUIC не поднимается.
    # Пустая строка = не передавать флаг (тогда решает config.yml или cloudflared).
    tunnel_protocol: str = "http2"

    # Бэкенд
    backend_workdir: str = ""        # пусто = paths.default_backend_workdir()
    # ?token=… в ссылке вместо заголовка Authorization (для клиентов, где заголовок
    # не задать). Токен вырезается из логов.
    allow_query_token: bool = False  # на новых установках секрет не помещаем в URL по умолчанию
    # Все инструменты, кроме server_info, скрыты в стандартном режиме.
    # Временный ручной opt-in через settings.json; GUI-переключатели — в отдельном PR.
    enable_advanced_tools: bool = False
    enable_execution_tools: bool = False
    enable_oauth: bool = True  # OAuth DCR + browser consent for read-only external MCP clients
    default_access_profile: str = DEFAULT_ACCESS_PROFILE

    # Поведение
    start_services_on_launch: bool = False
    minimize_to_tray_on_close: bool = True
    auto_restart: bool = True

    # New consent is separate from retired automatic update flags.
    update_check_on_startup: bool = False
    update_auto_check: bool = False
    update_auto_download: bool = False
    update_auto_install: bool = False
    update_channel: str = "stable"

    # Постоянное логирование (v1.0.0 Wave 2)
    logging_enabled: bool = True
    logging_level: str = "INFO"
    logging_max_file_mb: int = 10
    logging_retention_days: int = 30
    logging_max_total_mb: int = 200
    logging_auto_rotate: bool = True
    logging_archive_enabled: bool = True

    # Интерфейс и окно (v0.9.0)
    theme_mode: str = "dark"         # dark | light | system
    language: str = "ru"             # ru | en
    ui_font_family: str = DEFAULT_UI_FONT_FAMILY
    ui_font_style: str = DEFAULT_FONT_STYLE
    mono_font_family: str = DEFAULT_MONO_FONT_FAMILY
    mono_font_style: str = DEFAULT_FONT_STYLE
    ui_font_size: int = DEFAULT_UI_FONT_SIZE
    activity_chart_range: str = "3m"
    sidebar_collapsed: bool = False
    window_width: int = 1120
    window_height: int = 760
    window_x: int | None = None
    window_y: int | None = None
    window_maximized: bool = False
    # Dynamic Island & MCP Live Hub (v1.4.0)
    island_enabled: bool = True
    island_style: str = "notch"               # notch | capsule
    island_neon_level: str = "soft"           # off | soft | expressive
    island_density: str = "compact"           # compact | comfortable
    island_idle_mode: str = "minimal"         # minimal | server_clients | active_tasks | last_result | extension_widget
    island_idle_pinned: bool = False
    island_idle_widget_id: str = ""
    island_display_mode: str = "always"       # always | active_only
    island_monitor: str = "primary"           # primary | active | <QScreen.name()>
    island_position: str = "top_center"       # top_center | top_left | top_right
    island_margin_top: int = 0
    island_margin_x: int = 16
    island_expand_trigger: str = "click"      # click | hover
    island_animations_enabled: bool = True
    island_hide_fullscreen: bool = True
    island_categories: list[str] = field(default_factory=lambda: list(ISLAND_EVENT_CATEGORIES))
    island_sound_mode: str = "off"             # off | important | all
    pinned_island_widgets: list[str] = field(default_factory=list)
    favorite_quick_actions: list[str] = field(default_factory=list)
    global_palette_hotkey_enabled: bool = False
    global_palette_hotkey: str = "Ctrl+Alt+Space"
    notifications_quiet_mode: bool = False
    notification_categories: list[str] = field(default_factory=lambda: list(ISLAND_EVENT_CATEGORIES))
    # Закреплённые страницы расширений (v1.4.0)
    pinned_extension_pages: list[str] = field(default_factory=list)
    migrated_from_provider: str = field(default="", repr=False, compare=False)

    # ------------------------------------------------------------------ свойства
    @property
    def is_quick_tunnel(self) -> bool:
        return self.active_provider == PROVIDER_CF_QUICK

    @property
    def has_public_url(self) -> bool:
        """Адрес своего домена задан (без него режим named не запустится)."""
        return bool(self.public_url)

    def local_host(self) -> str:
        """Адрес, по которому стучаться к серверу с этой же машины."""
        return "127.0.0.1" if self.server_host in ("0.0.0.0", "::", "") else self.server_host

    def has_named_tunnel_config(self) -> bool:
        return Path(self.cloudflared_config).expanduser().is_file()

    # ------------------------------------------------------------------ файл
    @classmethod
    def path(cls) -> Path:
        return user_data_dir() / SETTINGS_FILE

    @classmethod
    def load(cls) -> "Settings":
        try:
            data = json.loads(cls.path().read_text(encoding="utf-8"))
        except FileNotFoundError:
            return cls.first_run()
        except (OSError, ValueError):
            # Битый файл не должен мешать старту — работаем на дефолтах.
            return cls()
        if not isinstance(data, dict):
            return cls()
        known = {f.name for f in fields(cls) if f.name != "migrated_from_provider"}
        try:
            settings = cls(**{k: v for k, v in data.items() if k in known})
        except TypeError:
            return cls()
        if "active_provider" not in data:
            settings.active_provider = (
                PROVIDER_CF_NAMED if settings.tunnel_mode == TUNNEL_NAMED else PROVIDER_CF_QUICK
            )
        raw_provider = str(data.get("active_provider") or settings.active_provider)
        was_migrated = raw_provider in (REMOVED_PROVIDER_OPENAI, PROVIDER_LOCAL)
        if raw_provider == PROVIDER_LOCAL:
            # Legacy Local only UI mode -> safe state with no active external transport.
            settings.migrated_from_provider = PROVIDER_LOCAL
            settings.active_provider = PROVIDER_NONE
        settings.sanitize()
        if was_migrated:
            try:
                settings.save()
            except OSError:
                pass
        return settings

    @classmethod
    def first_run(cls) -> "Settings":
        """Первый запуск (нет settings.json): всегда «Временный адрес» без домена.

        Он работает без аккаунта Cloudflare. Свой домен пользователь включает сам,
        когда настроит туннель, — даже если config.yml уже есть, мы не знаем, какой
        из его адресов отдать клиентам.
        """
        settings = cls()
        try:
            settings.save()
        except OSError:
            pass
        return settings

    def sanitize(self) -> None:
        """Подправить значения, которые могли быть отредактированы вручную."""
        for field_name in (
            "allow_query_token",
            "enable_advanced_tools",
            "enable_execution_tools",
            "enable_oauth",
            "logging_enabled",
            "logging_auto_rotate",
            "logging_archive_enabled",
            "update_check_on_startup",
            "update_auto_check",
            "update_auto_download",
            "update_auto_install",
        ):
            if not isinstance(getattr(self, field_name), bool):
                default_val = field_name.startswith("logging_")
                setattr(self, field_name, default_val)
        self.update_auto_check = False
        self.update_auto_download = False
        self.update_auto_install = False
        if self.update_channel != "stable":
            self.update_channel = "stable"
        # Query tokens can leak via logs, history and copied URLs. OAuth
        # replaces the need for them; disable on existing installs too.
        self.allow_query_token = False
        if not self.enable_advanced_tools:
            self.enable_execution_tools = False
        if self.tunnel_mode not in TUNNEL_MODES:
            self.tunnel_mode = DEFAULT_TUNNEL_MODE
        if self.active_provider == REMOVED_PROVIDER_OPENAI:
            # Safely migrate removed OpenAI Tunnel to no-active-transport state; never auto-publish.
            self.migrated_from_provider = REMOVED_PROVIDER_OPENAI
            self.active_provider = PROVIDER_NONE
        elif self.active_provider not in ACTIVE_PROVIDERS:
            self.active_provider = (
                PROVIDER_CF_NAMED if self.tunnel_mode == TUNNEL_NAMED else PROVIDER_CF_QUICK
            )
        elif self.active_provider == PROVIDER_CF_NAMED:
            self.tunnel_mode = TUNNEL_NAMED
        elif self.active_provider == PROVIDER_CF_QUICK:
            self.tunnel_mode = TUNNEL_QUICK
        if not isinstance(self.default_access_profile, str) or self.default_access_profile not in ACCESS_PROFILES:
            # Fail closed when persisted policy value is invalid/corrupted.
            self.default_access_profile = "safe"
        if not isinstance(self.logging_level, str) or self.logging_level.strip().upper() not in LOG_LEVEL_NAMES:
            self.logging_level = "INFO"
        else:
            self.logging_level = self.logging_level.strip().upper()
        for attr, default, minimum, maximum in (
            ("logging_max_file_mb", 10, 1, 512),
            ("logging_retention_days", 30, 1, 3650),
            ("logging_max_total_mb", 200, 10, 10240),
        ):
            val = getattr(self, attr)
            if not isinstance(val, int) or isinstance(val, bool) or val < minimum or val > maximum:
                setattr(self, attr, default)
        if self.logging_max_total_mb < self.logging_max_file_mb:
            self.logging_max_total_mb = self.logging_max_file_mb
        self.mcp_path = normalize_mcp_path(self.mcp_path)
        self.server_health_path = normalize_mcp_path(self.server_health_path)
        url = normalize_public_url(self.public_url, self.mcp_path)
        if (urlsplit(url).hostname or "").endswith(".trycloudflare.com"):
            url = ""  # временный адрес — не свой домен
        if url in _LEGACY_DEFAULT_PUBLIC_URLS and not self.has_named_tunnel_config():
            url = ""
        if not url and self.active_provider == PROVIDER_CF_NAMED:
            try:
                from app.core import domain_state

                wiz = domain_state.load()
                if wiz.hostname:
                    url = normalize_public_url(wiz.hostname, self.mcp_path)
            except Exception:  # noqa: BLE001
                pass
        self.public_url = url
        if (
            self.active_provider == PROVIDER_CF_NAMED
            and not self.public_url
            and self.tunnel_mode == TUNNEL_NAMED
            and not self.has_named_tunnel_config()
        ):
            # Домен не настроен вообще — «Свой домен» не запустится, остаётся временный.
            self.tunnel_mode = TUNNEL_QUICK
            self.active_provider = PROVIDER_CF_QUICK
        if self.theme_mode not in ("dark", "light", "system"):
            self.theme_mode = "dark"
        if self.language not in ("ru", "en", "system"):
            self.language = "ru"
        self.ui_font_family = sanitize_font_family(self.ui_font_family)
        self.ui_font_style = sanitize_font_style(self.ui_font_style)
        self.mono_font_family = sanitize_font_family(self.mono_font_family)
        self.mono_font_style = sanitize_font_style(self.mono_font_style)
        if (
            not isinstance(self.ui_font_size, int)
            or isinstance(self.ui_font_size, bool)
            or self.ui_font_size < MIN_UI_FONT_SIZE
            or self.ui_font_size > MAX_UI_FONT_SIZE
        ):
            self.ui_font_size = DEFAULT_UI_FONT_SIZE
        if not isinstance(self.sidebar_collapsed, bool):
            self.sidebar_collapsed = False
        if not isinstance(self.activity_chart_range, str) or self.activity_chart_range not in CHART_RANGES:
            self.activity_chart_range = "3m"
        if not isinstance(self.window_maximized, bool):
            self.window_maximized = False
        for attr, default, minimum, maximum in (
            ("window_width", 1120, 860, 4096),
            ("window_height", 760, 600, 4096),
        ):
            val = getattr(self, attr)
            if not isinstance(val, int) or isinstance(val, bool) or val < minimum or val > maximum:
                setattr(self, attr, default)
        for coord in ("window_x", "window_y"):
            val = getattr(self, coord)
            if val is not None and (not isinstance(val, int) or isinstance(val, bool)):
                setattr(self, coord, None)
        for island_bool in (
            "island_enabled",
            "island_animations_enabled",
            "island_hide_fullscreen",
            "island_idle_pinned",
        ):
            if not isinstance(getattr(self, island_bool), bool):
                setattr(self, island_bool, True)
        for opt_false_bool in ("global_palette_hotkey_enabled", "notifications_quiet_mode"):
            if not isinstance(getattr(self, opt_false_bool), bool):
                setattr(self, opt_false_bool, False)
        if not isinstance(self.island_style, str) or self.island_style not in ISLAND_STYLES:
            self.island_style = "notch"
        if not isinstance(self.island_neon_level, str) or self.island_neon_level not in ISLAND_NEON_LEVELS:
            self.island_neon_level = "soft"
        if not isinstance(self.island_density, str) or self.island_density not in ISLAND_DENSITIES:
            self.island_density = "compact"
        if not isinstance(self.island_idle_mode, str) or self.island_idle_mode not in ISLAND_IDLE_MODES:
            self.island_idle_mode = "minimal"
        if not isinstance(self.island_idle_widget_id, str) or (
            self.island_idle_widget_id and not _PINNED_ISLAND_WIDGET_RE.fullmatch(self.island_idle_widget_id)
        ):
            self.island_idle_widget_id = ""
        if not isinstance(self.global_palette_hotkey, str) or not _HOTKEY_SPEC_RE.fullmatch(
            self.global_palette_hotkey.strip()
        ):
            self.global_palette_hotkey = "Ctrl+Alt+Space"
        else:
            self.global_palette_hotkey = self.global_palette_hotkey.strip()
        if not isinstance(self.island_display_mode, str) or self.island_display_mode not in ISLAND_DISPLAY_MODES:
            self.island_display_mode = "always"
        if (
            not isinstance(self.island_monitor, str)
            or not self.island_monitor.strip()
            or len(self.island_monitor.strip()) > 80
            or any(ord(ch) < 32 for ch in self.island_monitor)
        ):
            self.island_monitor = "primary"
        else:
            self.island_monitor = self.island_monitor.strip()
        if not isinstance(self.island_position, str) or self.island_position not in ISLAND_POSITIONS:
            self.island_position = "top_center"
        for attr, default, minimum, maximum in (
            ("island_margin_top", 0, 0, 120),
            ("island_margin_x", 16, 0, 240),
        ):
            val = getattr(self, attr)
            if not isinstance(val, int) or isinstance(val, bool) or val < minimum or val > maximum:
                setattr(self, attr, default)
        if not isinstance(self.island_expand_trigger, str) or self.island_expand_trigger not in ISLAND_EXPAND_TRIGGERS:
            self.island_expand_trigger = "click"
        if not isinstance(self.island_sound_mode, str) or self.island_sound_mode not in ISLAND_SOUND_MODES:
            self.island_sound_mode = "off"
        if not isinstance(self.island_categories, list):
            self.island_categories = list(ISLAND_EVENT_CATEGORIES)
        else:
            seen_cats: list[str] = []
            for item in self.island_categories:
                if isinstance(item, str) and item in ISLAND_EVENT_CATEGORIES and item not in seen_cats:
                    seen_cats.append(item)
            self.island_categories = seen_cats
        if not isinstance(self.notification_categories, list):
            self.notification_categories = list(ISLAND_EVENT_CATEGORIES)
        else:
            seen_ncats: list[str] = []
            for item in self.notification_categories:
                if isinstance(item, str) and item in ISLAND_EVENT_CATEGORIES and item not in seen_ncats:
                    seen_ncats.append(item)
            self.notification_categories = seen_ncats
        if not isinstance(self.pinned_island_widgets, list):
            self.pinned_island_widgets = []
        else:
            seen_wids: list[str] = []
            for item in self.pinned_island_widgets:
                if (
                    isinstance(item, str)
                    and _PINNED_ISLAND_WIDGET_RE.fullmatch(item)
                    and item not in seen_wids
                    and len(seen_wids) < 24
                ):
                    seen_wids.append(item)
            self.pinned_island_widgets = seen_wids
        if not isinstance(self.favorite_quick_actions, list):
            self.favorite_quick_actions = []
        else:
            seen_favs: list[str] = []
            for item in self.favorite_quick_actions:
                if (
                    isinstance(item, str)
                    and _QUICK_ACTION_ID_RE.fullmatch(item)
                    and item not in seen_favs
                    and len(seen_favs) < 32
                ):
                    seen_favs.append(item)
            self.favorite_quick_actions = seen_favs
        if not isinstance(self.pinned_extension_pages, list):
            self.pinned_extension_pages = []
        else:
            seen_pins: list[str] = []
            for item in self.pinned_extension_pages:
                if (
                    isinstance(item, str)
                    and _PINNED_EXT_PAGE_RE.fullmatch(item)
                    and item not in seen_pins
                    and len(seen_pins) < 32
                ):
                    seen_pins.append(item)
            self.pinned_extension_pages = seen_pins

    def save(self) -> None:
        from app.core.atomic_io import atomic_write_json

        target = self.path()
        payload = asdict(self)
        payload.pop("migrated_from_provider", None)
        atomic_write_json(target, payload, indent=2, restrict_acl=False)
