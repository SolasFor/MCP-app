"""Models, manifest schema validation, and API compatibility checks for Extensions."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

SDK_API_VERSION = "1.0"
SUPPORTED_API_MAJOR = 1
SUPPORTED_API_MINOR = 6

RESERVED_SYSTEM_PAGE_IDS = frozenset({
    "home",
    "connections",
    "clients",
    "gateway",
    "tasks",
    "workspaces",
    "extensions",
    "devices",
    "security",
    "logs",
    "settings",
    "servers",
    "server_manager",
    "managed_servers",
    "automation",
})
FORBIDDEN_MANIFEST_KEYS = frozenset({
    "python_widgets",
    "qwidget_class",
    "qwidget_entrypoint",
    "override_system_pages",
    "auto_pin",
    "auto_pin_pages",
    "auto_pin_widgets",
    "force_pinned",
    "force_widget_visible",
    "sidebar_order",
    "widget_order",
})
ALLOWED_SUPPORTED_ACTION_KINDS = frozenset({"ui_action", "open_page", "cancel_task"})

EXTENSION_ACCESS_MODES = ("allowlist", "full")
EXTENSION_POLICY_LEGACY = 1
EXTENSION_POLICY_EXPLICIT = 2
EXTENSION_POLICY_UNIFIED = 3


def parse_localized_descriptions(data: dict[str, Any]) -> dict[str, str]:
    """Extract optional sanitized language -> description map from manifest/tool JSON."""
    out: dict[str, str] = {}
    raw_map = data.get("descriptions")
    if isinstance(raw_map, dict):
        for raw_lang, raw_val in raw_map.items():
            lang = str(raw_lang or "").strip().lower()
            text = str(raw_val or "").strip()
            if lang and len(lang) <= 12 and text:
                out[lang] = text
    for lang in ("ru", "en"):
        alt = data.get(f"description_{lang}")
        if isinstance(alt, str) and alt.strip() and lang not in out:
            out[lang] = alt.strip()
    return out


def parse_localized_titles(data: dict[str, Any]) -> dict[str, str]:
    """Extract optional sanitized language -> title map from manifest/page/action JSON."""
    out: dict[str, str] = {}
    raw_map = data.get("titles")
    if isinstance(raw_map, dict):
        for raw_lang, raw_val in raw_map.items():
            lang = str(raw_lang or "").strip().lower()
            text = str(raw_val or "").strip()
            if lang and len(lang) <= 12 and text and len(text) <= 120:
                out[lang] = text
    for lang in ("ru", "en"):
        alt = data.get(f"title_{lang}")
        if isinstance(alt, str) and alt.strip() and len(alt.strip()) <= 120 and lang not in out:
            out[lang] = alt.strip()
    return out


def normalize_disabled_tools(manifest: "ExtensionManifest", disabled_tools: Iterable[str]) -> tuple[str, ...]:
    """Normalize disabled tool names in manifest order while preserving off-manifest entries."""
    disabled_set = {str(x).strip() for x in disabled_tools if str(x).strip()}
    if not disabled_set:
        return ()
    manifest_names = [t.name for t in manifest.tools]
    manifest_set = set(manifest_names)
    ordered = [
        *(name for name in manifest_names if name in disabled_set),
        *(name for name in sorted(disabled_set) if name not in manifest_set),
    ]
    return tuple(dict.fromkeys(ordered))


def migrate_extension_policy(
    manifest: "ExtensionManifest",
    *,
    raw_policy_version: object,
    raw_access_mode: object = "allowlist",
    raw_allowed_clients: tuple[str, ...] = (),
    raw_approved_tools: tuple[str, ...] = (),
    raw_disabled_tools: tuple[str, ...] = (),
) -> tuple[int, tuple[str, ...], tuple[str, ...], bool]:
    """Migrate legacy v1/v2 or unknown extension policies into unified v3 without widening access.

    Returns ``(policy_version, allowed_clients, disabled_tools, migrated_from_legacy)``.
    """
    orig_ver: int | None
    if raw_policy_version is None:
        orig_ver = EXTENSION_POLICY_LEGACY
    elif isinstance(raw_policy_version, bool):
        orig_ver = None
    elif isinstance(raw_policy_version, int):
        orig_ver = raw_policy_version
    elif isinstance(raw_policy_version, str):
        try:
            orig_ver = int(raw_policy_version.strip())
        except ValueError:
            orig_ver = None
    else:
        orig_ver = None

    manifest_tools = manifest.tools
    manifest_names = [t.name for t in manifest_tools]
    clean_clients = tuple(dict.fromkeys(str(c).strip() for c in raw_allowed_clients if str(c).strip()))
    disabled_set = {str(x).strip() for x in raw_disabled_tools if str(x).strip()}
    approved_set = {str(x).strip() for x in raw_approved_tools if str(x).strip()}

    if orig_ver == EXTENSION_POLICY_UNIFIED:
        return (
            EXTENSION_POLICY_UNIFIED,
            clean_clients,
            normalize_disabled_tools(manifest, disabled_set),
            False,
        )

    if orig_ver == EXTENSION_POLICY_EXPLICIT:
        mode = normalize_extension_access_mode(str(raw_access_mode or "allowlist"))
        if mode == "full":
            blocked: set[str] = set()
        elif clean_clients or approved_set:
            # Previously unapproved tools in v2 allowlist must remain blocked after migration.
            blocked = {name for name in manifest_names if name not in approved_set}
        else:
            blocked = set()
        return (
            EXTENSION_POLICY_UNIFIED,
            clean_clients,
            normalize_disabled_tools(manifest, disabled_set | blocked),
            True,
        )

    if orig_ver == EXTENSION_POLICY_LEGACY:
        # In v1 (HEAD a91227a), unapproved mutating tools were forbidden to allowlist callers
        # regardless of raw_access_mode; empty allowed_clients in v3 also narrows remote access.
        blocked = {t.name for t in manifest_tools if (not t.read_only) and t.name not in approved_set}
        return (
            EXTENSION_POLICY_UNIFIED,
            clean_clients,
            normalize_disabled_tools(manifest, disabled_set | blocked),
            True,
        )

    if orig_ver is not None and orig_ver > EXTENSION_POLICY_UNIFIED:
        # Unknown future policy version: fail closed until explicit owner review.
        return (
            EXTENSION_POLICY_UNIFIED,
            (),
            normalize_disabled_tools(manifest, disabled_set | set(manifest_names)),
            True,
        )

    # Corrupt/unknown version (< 1 or non-integer): never trust raw_access_mode="full";
    # keep all unapproved tools blocked conservatively.
    blocked = {name for name in manifest_names if name not in approved_set}
    return (
        EXTENSION_POLICY_UNIFIED,
        clean_clients,
        normalize_disabled_tools(manifest, disabled_set | blocked),
        True,
    )


def normalize_extension_access_mode(value: str | None) -> str:
    """Normalize extension access mode, failing closed to 'allowlist' on invalid input."""
    clean = (value or "").strip().lower()
    if clean in EXTENSION_ACCESS_MODES:
        return clean
    return "allowlist"

ALLOWED_EXTENSION_PERMISSIONS = frozenset({
    "read_metrics",
    "git_read",
    "git_write",
    "docker_read",
    "docker_diagnostics",
    "docker_control",
    "docker_resources",
    "browser_control",
    "browser_read",
    "browser_navigate",
    "browser_interact",
    "process_info",
    "secrets_read",
    "workspace_read",
    "network_local",
    "github_read",
})

ALLOWED_UI_COMPONENT_TYPES = frozenset({
    "status_card",
    "metric",
    "action_button",
    "table",
    "notice",
})

_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9.-]+))?(?:\+([A-Za-z0-9.-]+))?$")
_API_VERSION_RE = re.compile(r"^(\d+)\.(\d+)$")
_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_OWNER_SETTING_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
_OWNER_JSON_PATH_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}(?:\.[a-z][a-z0-9_]{0,31}){0,3}$")
_OWNER_CHOICE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

EXTENSION_TRUST_SOURCES = ("bundled_official", "signed_zip", "pinned_zip")
EXTENSION_VERIFICATION_METHODS = ("bundled_official", "ed25519", "pinned_sha256")


def canonical_extension_source(raw_source: str, verified_by: str = "") -> str:
    """Normalize legacy or current extension trust source labels without widening trust."""
    clean = (raw_source or "").strip().lower()
    if clean in ("official", "bundled_official"):
        return "bundled_official"
    if clean == "signed_zip" or (clean == "zip" and (verified_by or "").startswith("ed25519:")):
        return "signed_zip"
    return "pinned_zip"


def validate_category(category: Any) -> str:
    """Validate optional manifest category slug."""
    if category is None:
        return "general"
    if not isinstance(category, str):
        raise ValueError("Manifest 'category' must be a string")
    clean = category.strip().lower()
    if not clean:
        return "general"
    if not _CATEGORY_RE.match(clean):
        raise ValueError(f"Invalid extension category: {category!r}")
    return clean


def validate_publisher(publisher: Any) -> str:
    """Validate optional manifest publisher display label."""
    if publisher is None:
        return ""
    if not isinstance(publisher, str):
        raise ValueError("Manifest 'publisher' must be a string")
    clean = publisher.strip()
    if len(clean) > 120 or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise ValueError(f"Invalid extension publisher: {publisher!r}")
    return clean


def validate_extension_id(ext_id: str) -> str:
    clean = (ext_id or "").strip()
    if not _ID_RE.match(clean):
        raise ValueError(f"Invalid extension id: {ext_id!r}")
    return clean


def parse_semver(version: str) -> tuple[int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse strict SemVer X.Y.Z[-prerelease][+build] for validation and comparison."""
    if not isinstance(version, str):
        raise ValueError(f"Invalid extension version (expected X.Y.Z): {version!r}")
    clean = version.strip()
    m = _VERSION_RE.match(clean)
    if not m:
        raise ValueError(f"Invalid extension version (expected X.Y.Z): {version!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4) or ""
    pre_parts: list[tuple[int, int | str]] = []
    if m.group(4) is not None:
        segs = pre_raw.split(".")
        if any(not s for s in segs):
            raise ValueError(f"Invalid SemVer prerelease segment in {version!r}")
        for seg in segs:
            pre_parts.append((0, int(seg)) if seg.isdigit() else (1, seg))
    return major, minor, patch, tuple(pre_parts)


def compare_semver(left: str, right: str) -> int:
    """Compare two SemVer strings returning -1, 0, or 1 according to SemVer 2.0.0 precedence."""
    la, lb, lc, lpre = parse_semver(left)
    ra, rb, rc, rpre = parse_semver(right)
    if (la, lb, lc) != (ra, rb, rc):
        return -1 if (la, lb, lc) < (ra, rb, rc) else 1
    if not lpre and not rpre:
        return 0
    if not lpre:
        return 1
    if not rpre:
        return -1
    if lpre == rpre:
        return 0
    return -1 if lpre < rpre else 1


def validate_semver(version: str) -> str:
    parse_semver(version)
    return version.strip()


def check_api_compatibility(api_version: str) -> tuple[bool, str]:
    """Verify whether extension SDK api_version matches supported major/minor bounds."""
    clean = (api_version or "").strip()
    match = _API_VERSION_RE.match(clean)
    if not match:
        return False, f"Malformed api_version {api_version!r} (expected '<major>.<minor>')"
    major = int(match.group(1))
    minor = int(match.group(2))
    if major != SUPPORTED_API_MAJOR:
        return False, (
            f"Incompatible extension api_version {clean!r}: "
            f"core supports {SUPPORTED_API_MAJOR}.0..{SUPPORTED_API_MAJOR}.{SUPPORTED_API_MINOR}"
        )
    if minor > SUPPORTED_API_MINOR:
        return False, (
            f"Extension requires newer SDK api_version {clean!r} "
            f"(max supported {SUPPORTED_API_MAJOR}.{SUPPORTED_API_MINOR})"
        )
    return True, "ok"


def supports_caller_context(api_version: str) -> bool:
    """API 1.3+ opt-in; legacy workers receive exactly their original IPC shape."""
    ok, _ = check_api_compatibility(api_version)
    return ok and int(api_version.strip().split(".")[1]) >= 3


def supports_declarative_ui_v14(api_version: str) -> bool:
    """API 1.4+ opt-in for native declarative UI pages and Home dashboard widgets."""
    ok, _ = check_api_compatibility(api_version)
    return ok and int(api_version.strip().split(".")[1]) >= 4


def supports_contributions_v15(api_version: str) -> bool:
    """API 1.5+ opt-in for UI Contributions, Hooks, Service Providers, and Status Provider."""
    ok, _ = check_api_compatibility(api_version)
    return ok and int(api_version.strip().split(".")[1]) >= 5


def supports_navigation_v16(api_version: str) -> bool:
    """API 1.6+ opt-in for pinnable Extension Navigation, Page Activity, Dynamic Island events, and Supported Actions."""
    ok, _ = check_api_compatibility(api_version)
    return ok and int(api_version.strip().split(".")[1]) >= 6


def validate_entrypoint(entrypoint: str) -> str:
    raw = (entrypoint or "").strip().replace("\\", "/")
    if not raw or "\x00" in raw or raw.startswith("/") or ":" in raw:
        raise ValueError(f"Unsafe extension entrypoint: {entrypoint!r}")
    posix = PurePosixPath(raw)
    if posix.is_absolute() or any(part in ("", ".", "..") for part in posix.parts):
        raise ValueError(f"Invalid relative extension entrypoint: {entrypoint!r}")
    if not raw.lower().endswith(".py"):
        raise ValueError(f"Extension entrypoint must be a .py script: {entrypoint!r}")
    return raw


@dataclass(frozen=True)
class ExtensionToolSpec:
    """Tool exported by an extension and gated by extension/OAuth permissions."""

    name: str
    description: str = ""
    permission: str = ""
    read_only: bool = True
    input_schema: dict[str, Any] = field(default_factory=dict)
    descriptions: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not _TOOL_NAME_RE.match(self.name):
            raise ValueError(f"Invalid extension tool name: {self.name!r}")
        if self.permission and self.permission not in ALLOWED_EXTENSION_PERMISSIONS:
            raise ValueError(f"Unknown extension permission: {self.permission!r}")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "permission": self.permission,
            "read_only": self.read_only,
            "input_schema": dict(self.input_schema),
        }
        if self.descriptions:
            out["descriptions"] = dict(self.descriptions)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExtensionToolSpec:
        return cls(
            name=str(data.get("name") or "").strip(),
            description=str(data.get("description") or "").strip(),
            permission=str(data.get("permission") or "").strip(),
            read_only=bool(data.get("read_only", True)),
            input_schema=dict(data.get("input_schema") or {}),
            descriptions=parse_localized_descriptions(data),
        )


@dataclass(frozen=True)
class DeclarativeUIComponent:
    """Safe declarative UI widget descriptor rendered by the core GUI."""

    id: str
    type: str
    title: str
    description: str = ""
    tool: str = ""
    default_args: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("Declarative UI component id is required")
        if self.type not in ALLOWED_UI_COMPONENT_TYPES:
            raise ValueError(f"Unsupported declarative UI component type: {self.type!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "title": self.title,
            "description": self.description,
            "tool": self.tool,
            "default_args": dict(self.default_args),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DeclarativeUIComponent:
        return cls(
            id=str(data.get("id") or "").strip(),
            type=str(data.get("type") or "").strip(),
            title=str(data.get("title") or "").strip(),
            description=str(data.get("description") or "").strip(),
            tool=str(data.get("tool") or "").strip(),
            default_args=dict(data.get("default_args") or {}),
        )


_OWNER_SETTING_TYPES = ("choice", "boolean", "string", "integer", "string_list")


@dataclass(frozen=True)
class ExtensionSupportedActionSpec:
    """SDK 1.6 declarative description of an extension action safely routable by Core UI/Dynamic Island."""

    id: str
    title: str
    page_id: str
    kind: str = "ui_action"
    title_ru: str = ""
    title_en: str = ""
    description: str = ""
    description_ru: str = ""
    description_en: str = ""
    icon: str = ""
    required_permissions: tuple[str, ...] = ()
    dangerous: bool = False

    def __post_init__(self) -> None:
        from backend.extensions.ui_schema import FORBIDDEN_KEYS, validate_ui_icon, validate_ui_id

        clean_id = validate_ui_id(self.id, field_name="supported_actions.id")
        if clean_id in FORBIDDEN_KEYS:
            raise ValueError(f"Forbidden supported_actions.id: {clean_id!r}")
        object.__setattr__(self, "id", clean_id)
        clean_pid = validate_ui_id(self.page_id, field_name="supported_actions.page_id")
        object.__setattr__(self, "page_id", clean_pid)
        if self.kind not in ALLOWED_SUPPORTED_ACTION_KINDS:
            raise ValueError(f"Unsupported supported_actions.kind: {self.kind!r}")
        clean_title = self.title.strip()
        if not clean_title or len(clean_title) > 80:
            raise ValueError("supported_actions.title is required and <= 80 chars")
        object.__setattr__(self, "title", clean_title)
        if self.icon:
            object.__setattr__(self, "icon", validate_ui_icon(self.icon, default=""))
        for perm in self.required_permissions:
            if perm not in ALLOWED_EXTENSION_PERMISSIONS:
                raise ValueError(f"Unsupported permission in supported_actions: {perm!r}")

    def localized_title(self, lang: str) -> str:
        if lang == "en" and self.title_en:
            return self.title_en
        if lang == "ru" and self.title_ru:
            return self.title_ru
        return self.title

    def localized_description(self, lang: str) -> str:
        if lang == "en" and self.description_en:
            return self.description_en
        if lang == "ru" and self.description_ru:
            return self.description_ru
        return self.description

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "page_id": self.page_id,
            "kind": self.kind,
            "required_permissions": list(self.required_permissions),
            "dangerous": self.dangerous,
        }
        if self.title_ru:
            out["title_ru"] = self.title_ru
        if self.title_en:
            out["title_en"] = self.title_en
        if self.description:
            out["description"] = self.description
        if self.description_ru:
            out["description_ru"] = self.description_ru
        if self.description_en:
            out["description_en"] = self.description_en
        if self.icon:
            out["icon"] = self.icon
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExtensionSupportedActionSpec:
        if not isinstance(data, dict):
            raise ValueError("supported_actions entry must be a JSON object")
        for bad in FORBIDDEN_MANIFEST_KEYS:
            if bad in data:
                raise ValueError(f"Forbidden key in supported_actions: {bad!r}")
        raw_perms = data.get("required_permissions") or []
        if not isinstance(raw_perms, list) or any(not isinstance(p, str) for p in raw_perms):
            raise ValueError("supported_actions.required_permissions must be a list of strings")
        if "dangerous" in data and not isinstance(data["dangerous"], bool):
            raise ValueError("supported_actions.dangerous must be a boolean")
        titles = parse_localized_titles(data)
        descs = parse_localized_descriptions(data)
        return cls(
            id=str(data.get("id") or "").strip(),
            title=str(data.get("title") or "").strip(),
            page_id=str(data.get("page_id") or "").strip(),
            kind=str(data.get("kind") or "ui_action").strip(),
            title_ru=titles.get("ru", "")[:80],
            title_en=titles.get("en", "")[:80],
            description=str(data.get("description") or "").strip()[:240],
            description_ru=descs.get("ru", "")[:240],
            description_en=descs.get("en", "")[:240],
            icon=str(data.get("icon") or "").strip(),
            required_permissions=tuple(p.strip() for p in raw_perms if p.strip()),
            dangerous=bool(data.get("dangerous", False)),
        )


@dataclass(frozen=True)
class ExtensionUiPageSpec:
    """SDK 1.4–1.6 manifest declaration of a native desktop UI page."""

    id: str
    title: str
    title_ru: str = ""
    title_en: str = ""
    icon: str = "extensions"
    description: str = ""
    description_ru: str = ""
    description_en: str = ""
    refresh_interval_ms: int = 0
    required_permissions: tuple[str, ...] = ()
    pinnable: bool = True
    show_in_navigation: bool = True

    def __post_init__(self) -> None:
        from backend.extensions.ui_schema import MAX_REFRESH_INTERVAL_MS, MIN_REFRESH_INTERVAL_MS, validate_ui_icon, validate_ui_id

        clean_id = validate_ui_id(self.id, field_name="ui_pages.id")
        if clean_id in RESERVED_SYSTEM_PAGE_IDS:
            raise ValueError(f"Extension ui_pages.id {clean_id!r} conflicts with a reserved system page ID")
        object.__setattr__(self, "id", clean_id)
        if not self.title.strip() or len(self.title.strip()) > 120:
            raise ValueError("UI page title is required and <= 120 chars")
        if len(self.description) > 300 or len(self.description_ru) > 300 or len(self.description_en) > 300:
            raise ValueError("UI page description must be <= 300 chars")
        object.__setattr__(self, "icon", validate_ui_icon(self.icon, default="extensions"))
        ms = int(self.refresh_interval_ms)
        if ms != 0 and not (MIN_REFRESH_INTERVAL_MS <= ms <= MAX_REFRESH_INTERVAL_MS):
            raise ValueError(f"UI page refresh_interval_ms must be 0 or {MIN_REFRESH_INTERVAL_MS}..{MAX_REFRESH_INTERVAL_MS}")
        object.__setattr__(self, "refresh_interval_ms", ms)
        if not isinstance(self.pinnable, bool) or not isinstance(self.show_in_navigation, bool):
            raise ValueError("ui_pages 'pinnable' and 'show_in_navigation' must be booleans")
        for perm in self.required_permissions:
            if perm not in ALLOWED_EXTENSION_PERMISSIONS:
                raise ValueError(f"Unsupported permission in ui_pages: {perm!r}")

    def localized_title(self, lang: str) -> str:
        if lang == "en" and self.title_en:
            return self.title_en
        if lang == "ru" and self.title_ru:
            return self.title_ru
        return self.title

    def localized_description(self, lang: str) -> str:
        if lang == "en" and self.description_en:
            return self.description_en
        if lang == "ru" and self.description_ru:
            return self.description_ru
        return self.description

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "icon": self.icon,
            "refresh_interval_ms": self.refresh_interval_ms,
            "required_permissions": list(self.required_permissions),
            "pinnable": self.pinnable,
            "show_in_navigation": self.show_in_navigation,
        }
        if self.title_ru:
            out["title_ru"] = self.title_ru
        if self.title_en:
            out["title_en"] = self.title_en
        if self.description:
            out["description"] = self.description
        if self.description_ru:
            out["description_ru"] = self.description_ru
        if self.description_en:
            out["description_en"] = self.description_en
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExtensionUiPageSpec:
        for bad in FORBIDDEN_MANIFEST_KEYS:
            if bad in data:
                raise ValueError(f"Forbidden key in ui_pages: {bad!r}")
        if "override_page" in data or "system_page" in data:
            raise ValueError("Extensions cannot override system pages")
        raw_perms = data.get("required_permissions") or []
        if not isinstance(raw_perms, list):
            raise ValueError("ui_pages.required_permissions must be a list")
        raw_ms = data.get("refresh_interval_ms", 0)
        if isinstance(raw_ms, bool) or not isinstance(raw_ms, int):
            raise ValueError("ui_pages.refresh_interval_ms must be an integer")
        if "pinnable" in data and not isinstance(data["pinnable"], bool):
            raise ValueError("ui_pages.pinnable must be a boolean")
        if "show_in_navigation" in data and not isinstance(data["show_in_navigation"], bool):
            raise ValueError("ui_pages.show_in_navigation must be a boolean")
        titles = parse_localized_titles(data)
        descs = parse_localized_descriptions(data)
        return cls(
            id=str(data.get("id") or "").strip(),
            title=str(data.get("title") or "").strip(),
            title_ru=titles.get("ru", ""),
            title_en=titles.get("en", ""),
            icon=str(data.get("icon") or "extensions").strip(),
            description=str(data.get("description") or "").strip(),
            description_ru=descs.get("ru", ""),
            description_en=descs.get("en", ""),
            refresh_interval_ms=raw_ms,
            required_permissions=tuple(str(p).strip() for p in raw_perms if str(p).strip()),
            pinnable=bool(data.get("pinnable", True)),
            show_in_navigation=bool(data.get("show_in_navigation", True)),
        )


@dataclass(frozen=True)
class ExtensionDashboardWidgetSpec:
    """Optional SDK 1.4 bounded Home dashboard widget declaration (disabled by default)."""

    id: str
    title: str
    title_ru: str = ""
    title_en: str = ""
    max_metrics: int = 2
    refresh_interval_ms: int = 0
    required_permissions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        from backend.extensions.ui_schema import MAX_REFRESH_INTERVAL_MS, validate_ui_id

        object.__setattr__(self, "id", validate_ui_id(self.id, field_name="dashboard_widget.id"))
        if not self.title.strip() or len(self.title.strip()) > 120:
            raise ValueError("Dashboard widget title is required and <= 120 chars")
        if not (1 <= int(self.max_metrics) <= 4):
            raise ValueError("dashboard_widget.max_metrics must be 1..4")
        ms = int(self.refresh_interval_ms)
        if ms != 0 and not (5000 <= ms <= MAX_REFRESH_INTERVAL_MS):
            raise ValueError(f"dashboard_widget.refresh_interval_ms must be 0 or 5000..{MAX_REFRESH_INTERVAL_MS}")
        for perm in self.required_permissions:
            if perm not in ALLOWED_EXTENSION_PERMISSIONS:
                raise ValueError(f"Unsupported permission in dashboard_widget: {perm!r}")

    def localized_title(self, lang: str) -> str:
        if lang == "en" and self.title_en:
            return self.title_en
        if lang == "ru" and self.title_ru:
            return self.title_ru
        return self.title

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "max_metrics": self.max_metrics,
            "refresh_interval_ms": self.refresh_interval_ms,
            "required_permissions": list(self.required_permissions),
        }
        if self.title_ru:
            out["title_ru"] = self.title_ru
        if self.title_en:
            out["title_en"] = self.title_en
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExtensionDashboardWidgetSpec:
        raw_perms = data.get("required_permissions") or []
        if not isinstance(raw_perms, list):
            raise ValueError("dashboard_widget.required_permissions must be a list")
        raw_mm = data.get("max_metrics", 2)
        raw_ms = data.get("refresh_interval_ms", 0)
        if isinstance(raw_mm, bool) or not isinstance(raw_mm, int):
            raise ValueError("dashboard_widget.max_metrics must be an integer")
        if isinstance(raw_ms, bool) or not isinstance(raw_ms, int):
            raise ValueError("dashboard_widget.refresh_interval_ms must be an integer")
        return cls(
            id=str(data.get("id") or "").strip(),
            title=str(data.get("title") or "").strip(),
            title_ru=str(data.get("title_ru") or "").strip(),
            title_en=str(data.get("title_en") or "").strip(),
            max_metrics=raw_mm,
            refresh_interval_ms=raw_ms,
            required_permissions=tuple(str(p).strip() for p in raw_perms if str(p).strip()),
        )


@dataclass(frozen=True)
class OwnerSettingSpec:
    """Owner-local typed configuration setting rendered strictly inside the local desktop UI."""

    key: str
    config_file: str = "owner-config.json"
    json_path: str = ""
    type: str = "choice"
    choices: tuple[str, ...] = ()
    default: Any = ""
    title: str = ""
    description: str = ""
    min_value: int | None = None
    max_value: int | None = None
    max_length: int = 512
    max_items: int = 32

    def __post_init__(self) -> None:
        if not _OWNER_SETTING_KEY_RE.match(self.key):
            raise ValueError(f"Invalid owner setting key: {self.key!r}")
        if self.config_file != "owner-config.json":
            raise ValueError(f"Unsupported owner setting config_file: {self.config_file!r}")
        if not _OWNER_JSON_PATH_RE.match(self.json_path):
            raise ValueError(f"Invalid owner setting json_path: {self.json_path!r}")
        if self.type not in _OWNER_SETTING_TYPES:
            raise ValueError(f"Unsupported owner setting type: {self.type!r}")
        if self.type == "choice":
            if not (1 <= len(self.choices) <= 16):
                raise ValueError("Owner setting must declare 1..16 choices")
            for choice in self.choices:
                if not _OWNER_CHOICE_RE.match(choice):
                    raise ValueError(f"Invalid owner setting choice: {choice!r}")
            if len(set(self.choices)) != len(self.choices):
                raise ValueError("Duplicate owner setting choice")
            if self.default not in self.choices:
                raise ValueError(f"Default choice {self.default!r} must be listed in choices")
        elif self.type == "boolean":
            if not isinstance(self.default, bool):
                raise ValueError(f"Boolean owner setting {self.key!r} requires boolean default")
        elif self.type == "integer":
            if isinstance(self.default, bool) or not isinstance(self.default, int):
                raise ValueError(f"Integer owner setting {self.key!r} requires integer default")
            if self.min_value is not None and self.default < self.min_value:
                raise ValueError(f"Default for {self.key!r} below min_value")
            if self.max_value is not None and self.default > self.max_value:
                raise ValueError(f"Default for {self.key!r} above max_value")
        elif self.type == "string":
            if not isinstance(self.default, str) or len(self.default) > self.max_length:
                raise ValueError(f"String owner setting {self.key!r} default invalid")
        elif self.type == "string_list":
            if not isinstance(self.default, (tuple, list)) or len(self.default) > self.max_items:
                raise ValueError(f"List owner setting {self.key!r} default invalid")
            object.__setattr__(self, "default", tuple(str(x) for x in self.default))

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "config_file": self.config_file,
            "json_path": self.json_path,
            "type": self.type,
            "default": list(self.default) if self.type == "string_list" else self.default,
            "title": self.title,
            "description": self.description,
        }
        if self.type == "choice":
            out["choices"] = list(self.choices)
        if self.type == "integer":
            if self.min_value is not None:
                out["min_value"] = self.min_value
            if self.max_value is not None:
                out["max_value"] = self.max_value
        if self.type == "string":
            out["max_length"] = self.max_length
        if self.type == "string_list":
            out["max_items"] = self.max_items
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OwnerSettingSpec:
        stype = str(data.get("type") or "choice").strip()
        raw_choices = data.get("choices") or []
        if not isinstance(raw_choices, list):
            raise ValueError("Owner setting 'choices' must be an array")
        raw_default = data.get("default")
        if stype == "choice":
            default_val: Any = str(raw_default or "").strip()
        elif stype == "boolean":
            default_val = bool(raw_default) if isinstance(raw_default, bool) else raw_default
        elif stype == "integer":
            default_val = raw_default
        elif stype == "string_list":
            default_val = tuple(raw_default) if isinstance(raw_default, list) else raw_default
        else:
            default_val = "" if raw_default is None else raw_default
        return cls(
            key=str(data.get("key") or "").strip(),
            config_file=str(data.get("config_file") or "owner-config.json").strip(),
            json_path=str(data.get("json_path") or "").strip(),
            type=stype,
            choices=tuple(str(c).strip() for c in raw_choices if str(c).strip()),
            default=default_val,
            title=str(data.get("title") or "").strip(),
            description=str(data.get("description") or "").strip(),
            min_value=data.get("min_value"),
            max_value=data.get("max_value"),
            max_length=int(data.get("max_length", 512)),
            max_items=int(data.get("max_items", 32)),
        )


@dataclass(frozen=True)
class ExtensionManifest:
    """Validated manifest.json describing an MCP-app out-of-process extension."""

    id: str
    name: str
    version: str
    api_version: str
    entrypoint: str
    description: str = ""
    author: str = ""
    category: str = "general"
    publisher: str = ""
    official: bool = False
    permissions: tuple[str, ...] = ()
    tools: tuple[ExtensionToolSpec, ...] = ()
    ui_components: tuple[DeclarativeUIComponent, ...] = ()
    secret_keys: tuple[str, ...] = ()
    owner_settings: tuple[OwnerSettingSpec, ...] = ()
    min_profile: str = "allowlist"
    descriptions: dict[str, str] = field(default_factory=dict)
    ui_pages: tuple[ExtensionUiPageSpec, ...] = ()
    dashboard_widget: ExtensionDashboardWidgetSpec | None = None
    contributions: tuple[dict[str, Any], ...] = ()
    hooks: tuple[str, ...] = ()
    service_providers: tuple[dict[str, Any], ...] = ()
    default_permissions: tuple[str, ...] | None = None
    titles: dict[str, str] = field(default_factory=dict)
    dynamic_island: bool = False
    supported_actions: tuple[ExtensionSupportedActionSpec, ...] = ()

    def __post_init__(self) -> None:
        validate_extension_id(self.id)
        if not self.name.strip():
            raise ValueError("Extension name is required")
        validate_semver(self.version)
        object.__setattr__(self, "category", validate_category(self.category))
        object.__setattr__(self, "publisher", validate_publisher(self.publisher or self.author))
        ok, msg = check_api_compatibility(self.api_version)
        if not ok:
            raise ValueError(msg)
        validate_entrypoint(self.entrypoint)
        for perm in self.permissions:
            if perm not in ALLOWED_EXTENSION_PERMISSIONS:
                raise ValueError(f"Unsupported extension permission: {perm!r}")
        if self.default_permissions is not None:
            for perm in self.default_permissions:
                if perm not in ALLOWED_EXTENSION_PERMISSIONS or perm not in self.permissions:
                    raise ValueError(
                        f"Manifest 'default_permissions' entry {perm!r} must be declared in 'permissions'"
                    )
        for tool in self.tools:
            if tool.permission and tool.permission not in self.permissions:
                raise ValueError(
                    f"Tool {tool.name!r} requires undeclared permission {tool.permission!r}"
                )
        if self.min_profile not in ("allowlist", "full"):
            raise ValueError(f"Unsupported extension min_profile: {self.min_profile!r}")
        for key in self.secret_keys:
            if not key.strip() or len(key) > 64 or "/" in key or "\\" in key:
                raise ValueError(f"Invalid secret key declaration: {key!r}")
        seen_setting_keys: set[str] = set()
        for setting in self.owner_settings:
            if setting.key in seen_setting_keys:
                raise ValueError(f"Duplicate owner setting key: {setting.key!r}")
            if setting.type != "choice" and not supports_declarative_ui_v14(self.api_version):
                raise ValueError(f"Typed owner setting {setting.key!r} ({setting.type}) requires SDK api_version 1.4+")
            seen_setting_keys.add(setting.key)
        if (self.ui_pages or self.dashboard_widget is not None) and not supports_declarative_ui_v14(self.api_version):
            raise ValueError("Manifest 'ui_pages' and 'dashboard_widget' require SDK api_version 1.4+")
        if len(self.ui_pages) > 8:
            raise ValueError("Extension may declare at most 8 ui_pages")
        seen_pages: set[str] = set()
        for page in self.ui_pages:
            if page.id in seen_pages:
                raise ValueError(f"Duplicate ui_pages id: {page.id!r}")
            seen_pages.add(page.id)
            for req in page.required_permissions:
                if req not in self.permissions:
                    raise ValueError(f"UI page {page.id!r} requires undeclared permission {req!r}")
        if self.dashboard_widget is not None:
            for req in self.dashboard_widget.required_permissions:
                if req not in self.permissions:
                    raise ValueError(f"Dashboard widget requires undeclared permission {req!r}")
        if (self.contributions or self.hooks or self.service_providers) and not supports_contributions_v15(self.api_version):
            raise ValueError(
                "Manifest 'contributions', 'hooks', and 'service_providers' require SDK api_version 1.5+"
            )
        if self.contributions:
            from backend.extensions.contributions import parse_manifest_contributions

            parse_manifest_contributions(self)
        if self.hooks:
            for h in self.hooks:
                if not isinstance(h, str) or not h.strip() or len(h.strip()) > 64:
                    raise ValueError(f"Invalid manifest hook name: {h!r}")
        if self.service_providers:
            from backend.extensions.providers import parse_manifest_service_providers

            parse_manifest_service_providers(
                self.service_providers,
                declared_permissions=self.permissions,
                extension_id=self.id,
                extension_name=self.name,
            )
        if (self.dynamic_island or self.supported_actions) and not supports_navigation_v16(self.api_version):
            raise ValueError(
                "Manifest 'dynamic_island' and 'supported_actions' require SDK api_version 1.6+"
            )
        if len(self.supported_actions) > 24:
            raise ValueError("Extension may declare at most 24 supported_actions")
        seen_actions: set[str] = set()
        for act in self.supported_actions:
            if act.id in seen_actions:
                raise ValueError(f"Duplicate supported_actions id: {act.id!r}")
            seen_actions.add(act.id)
            if act.page_id not in seen_pages:
                raise ValueError(
                    f"Supported action {act.id!r} references undeclared ui_pages id {act.page_id!r}"
                )
            for req in act.required_permissions:
                if req not in self.permissions:
                    raise ValueError(
                        f"Supported action {act.id!r} requires undeclared permission {req!r}"
                    )

    def localized_name(self, lang: str) -> str:
        clean_lang = (lang or "").strip().lower()
        if clean_lang in self.titles and self.titles[clean_lang]:
            return self.titles[clean_lang]
        return self.name

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "api_version": self.api_version,
            "entrypoint": self.entrypoint,
            "description": self.description,
            "author": self.author,
            "category": self.category,
            "publisher": self.publisher,
            "official": self.official,
            "permissions": list(self.permissions),
            "tools": [t.to_dict() for t in self.tools],
            "ui_components": [c.to_dict() for c in self.ui_components],
            "secret_keys": list(self.secret_keys),
            "min_profile": self.min_profile,
        }
        if self.owner_settings:
            out["owner_settings"] = [s.to_dict() for s in self.owner_settings]
        if self.descriptions:
            out["descriptions"] = dict(self.descriptions)
        if self.ui_pages:
            out["ui_pages"] = [p.to_dict() for p in self.ui_pages]
        if self.dashboard_widget is not None:
            out["dashboard_widget"] = self.dashboard_widget.to_dict()
        if self.contributions:
            out["contributions"] = [dict(c) for c in self.contributions]
        if self.hooks:
            out["hooks"] = list(self.hooks)
        if self.service_providers:
            out["service_providers"] = [dict(sp) for sp in self.service_providers]
        if self.default_permissions is not None:
            out["default_permissions"] = list(self.default_permissions)
        if self.titles:
            out["titles"] = dict(self.titles)
        if self.dynamic_island:
            out["dynamic_island"] = True
        if self.supported_actions:
            out["supported_actions"] = [a.to_dict() for a in self.supported_actions]
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExtensionManifest:
        if not isinstance(data, dict):
            raise ValueError("Manifest JSON must be an object")
        for bad in FORBIDDEN_MANIFEST_KEYS:
            if bad in data:
                raise ValueError(f"Security policy forbids manifest key {bad!r}")
        for req_str in ("id", "name", "version", "api_version", "entrypoint"):
            if not isinstance(data.get(req_str), str):
                raise ValueError(f"Manifest {req_str!r} must be a string")
        for opt_str in ("description", "author", "min_profile"):
            if opt_str in data and data[opt_str] is not None and not isinstance(data[opt_str], str):
                raise ValueError(f"Manifest {opt_str!r} must be a string")
        if "official" in data and not isinstance(data["official"], bool):
            raise ValueError("Manifest 'official' must be a boolean")
        if "dynamic_island" in data and not isinstance(data["dynamic_island"], bool):
            raise ValueError("Manifest 'dynamic_island' must be a boolean")
        raw_supported_actions = data.get("supported_actions")
        if raw_supported_actions is None:
            raw_supported_actions = []
        if not isinstance(raw_supported_actions, list) or any(not isinstance(item, dict) for item in raw_supported_actions):
            raise ValueError("Manifest 'supported_actions' must be a list of JSON objects")
        raw_tools = data.get("tools")
        if raw_tools is None:
            raw_tools = []
        raw_ui = data.get("ui_components")
        if raw_ui is None:
            raw_ui = []
        raw_owner_settings = data.get("owner_settings")
        if raw_owner_settings is None:
            raw_owner_settings = []
        raw_ui_pages = data.get("ui_pages")
        if raw_ui_pages is None:
            raw_ui_pages = []
        raw_widget = data.get("dashboard_widget")
        raw_contributions = data.get("contributions")
        if raw_contributions is None:
            raw_contributions = []
        raw_hooks = data.get("hooks")
        if raw_hooks is None:
            raw_hooks = []
        raw_providers = data.get("service_providers")
        if raw_providers is None:
            raw_providers = []
        raw_perms = data.get("permissions")
        if raw_perms is None:
            raw_perms = []
        raw_def_perms = data.get("default_permissions")
        if raw_def_perms is not None:
            if not isinstance(raw_def_perms, list) or any(not isinstance(p, str) for p in raw_def_perms):
                raise ValueError("Manifest 'default_permissions' must be a list of strings")
        raw_secrets = data.get("secret_keys")
        if raw_secrets is None:
            raw_secrets = []
        if (
            not isinstance(raw_tools, list)
            or not isinstance(raw_ui, list)
            or not isinstance(raw_owner_settings, list)
            or not isinstance(raw_ui_pages, list)
            or not isinstance(raw_contributions, list)
            or not isinstance(raw_hooks, list)
            or not isinstance(raw_providers, list)
            or not isinstance(raw_perms, list)
            or not isinstance(raw_secrets, list)
        ):
            raise ValueError("Manifest arrays must be JSON lists")
        if any(not isinstance(item, dict) for item in raw_tools):
            raise ValueError("Manifest 'tools' entries must be JSON objects")
        if any(not isinstance(item, dict) for item in raw_ui):
            raise ValueError("Manifest 'ui_components' entries must be JSON objects")
        if any(not isinstance(item, dict) for item in raw_owner_settings):
            raise ValueError("Manifest 'owner_settings' entries must be JSON objects")
        if any(not isinstance(item, dict) for item in raw_ui_pages):
            raise ValueError("Manifest 'ui_pages' entries must be JSON objects")
        if any(not isinstance(item, dict) for item in raw_contributions):
            raise ValueError("Manifest 'contributions' entries must be JSON objects")
        if any(not isinstance(h, str) for h in raw_hooks):
            raise ValueError("Manifest 'hooks' entries must be strings")
        if any(not isinstance(item, dict) for item in raw_providers):
            raise ValueError("Manifest 'service_providers' entries must be JSON objects")
        if raw_widget is not None and not isinstance(raw_widget, dict):
            raise ValueError("Manifest 'dashboard_widget' must be a JSON object")
        if any(not isinstance(p, str) for p in raw_perms) or any(not isinstance(k, str) for k in raw_secrets):
            raise ValueError("Manifest 'permissions' and 'secret_keys' entries must be strings")
        category = validate_category(data.get("category"))
        author_clean = str(data.get("author") or "").strip()
        publisher = validate_publisher(data.get("publisher") if "publisher" in data else author_clean)
        return cls(
            id=str(data.get("id") or "").strip(),
            name=str(data.get("name") or "").strip(),
            version=str(data.get("version") or "").strip(),
            api_version=str(data.get("api_version") or "").strip(),
            entrypoint=validate_entrypoint(str(data.get("entrypoint") or "")),
            description=str(data.get("description") or "").strip(),
            author=author_clean,
            category=category,
            publisher=publisher,
            official=bool(data.get("official", False)),
            permissions=tuple(p.strip() for p in raw_perms if p.strip()),
            tools=tuple(ExtensionToolSpec.from_dict(item) for item in raw_tools),
            ui_components=tuple(DeclarativeUIComponent.from_dict(item) for item in raw_ui),
            secret_keys=tuple(k.strip() for k in raw_secrets if k.strip()),
            owner_settings=tuple(OwnerSettingSpec.from_dict(item) for item in raw_owner_settings),
            min_profile=str(data.get("min_profile") or "allowlist").strip(),
            descriptions=parse_localized_descriptions(data),
            ui_pages=tuple(ExtensionUiPageSpec.from_dict(item) for item in raw_ui_pages),
            dashboard_widget=(
                ExtensionDashboardWidgetSpec.from_dict(raw_widget)
                if raw_widget is not None
                else None
            ),
            contributions=tuple(dict(item) for item in raw_contributions),
            hooks=tuple(str(h).strip() for h in raw_hooks if str(h).strip()),
            service_providers=tuple(dict(item) for item in raw_providers),
            default_permissions=(
                tuple(p.strip() for p in raw_def_perms if p.strip())
                if raw_def_perms is not None
                else None
            ),
            titles=parse_localized_titles(data),
            dynamic_island=bool(data.get("dynamic_island", False)),
            supported_actions=tuple(ExtensionSupportedActionSpec.from_dict(item) for item in raw_supported_actions),
        )


@dataclass(frozen=True)
class ExtensionVersionProvenance:
    """Verified trust & origin record bound to a specific installed or backed-up extension version."""

    version: str
    source: str
    verification_method: str
    package_sha256: str = ""
    verified_by: str = ""
    signer_key_id: str = ""
    publisher: str = ""
    publisher_verified: bool = False
    manifest_official_claimed: bool = False
    installed_at: float = 0.0
    backup_file_digests: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_semver(self.version)
        src = canonical_extension_source(self.source, self.verified_by)
        object.__setattr__(self, "source", src)
        method = (self.verification_method or "").strip().lower()
        if method not in EXTENSION_VERIFICATION_METHODS:
            if src == "bundled_official":
                method = "bundled_official"
            elif src == "signed_zip":
                method = "ed25519"
            else:
                method = "pinned_sha256"
        object.__setattr__(self, "verification_method", method)
        if not isinstance(self.publisher_verified, bool):
            raise ValueError("provenance.publisher_verified must be boolean")
        if not isinstance(self.manifest_official_claimed, bool):
            raise ValueError("provenance.manifest_official_claimed must be boolean")
        clean_digests = {
            str(k): str(v)
            for k, v in (self.backup_file_digests or {}).items()
            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
        }
        object.__setattr__(self, "backup_file_digests", clean_digests)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "version": self.version,
            "source": self.source,
            "verification_method": self.verification_method,
            "package_sha256": self.package_sha256,
            "verified_by": self.verified_by,
            "signer_key_id": self.signer_key_id,
            "publisher": self.publisher,
            "publisher_verified": self.publisher_verified,
            "manifest_official_claimed": self.manifest_official_claimed,
            "installed_at": self.installed_at,
        }
        if self.backup_file_digests:
            payload["backup_file_digests"] = dict(self.backup_file_digests)
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExtensionVersionProvenance:
        if not isinstance(data, dict):
            raise ValueError("provenance must be an object")
        raw_digests = data.get("backup_file_digests") or {}
        if not isinstance(raw_digests, dict):
            raise ValueError("provenance.backup_file_digests must be an object")
        return cls(
            version=str(data.get("version") or "").strip(),
            source=str(data.get("source") or "pinned_zip"),
            verification_method=str(data.get("verification_method") or ""),
            package_sha256=str(data.get("package_sha256") or ""),
            verified_by=str(data.get("verified_by") or ""),
            signer_key_id=str(data.get("signer_key_id") or ""),
            publisher=str(data.get("publisher") or ""),
            publisher_verified=bool(data.get("publisher_verified", False)),
            manifest_official_claimed=bool(data.get("manifest_official_claimed", False)),
            installed_at=float(data.get("installed_at") or 0.0),
            backup_file_digests={str(k): str(v) for k, v in raw_digests.items()},
        )


def infer_provenance_from_legacy(
    *,
    manifest: ExtensionManifest,
    raw_source: str,
    verified_by: str,
    package_sha256: str,
    installed_at: float,
) -> ExtensionVersionProvenance:
    """Construct truthful provenance for legacy registry records lacking explicit provenance."""
    src = canonical_extension_source(raw_source, verified_by)
    if src == "bundled_official":
        method = "bundled_official"
        signer = ""
        pub_verified = bool(manifest.official)
    elif src == "signed_zip":
        method = "ed25519"
        signer = verified_by[len("ed25519:"):] if verified_by.startswith("ed25519:") else ""
        pub_verified = False
    else:
        method = "pinned_sha256"
        signer = ""
        pub_verified = False
    return ExtensionVersionProvenance(
        version=manifest.version,
        source=src,
        verification_method=method,
        package_sha256=package_sha256,
        verified_by=verified_by,
        signer_key_id=signer,
        publisher=manifest.publisher,
        publisher_verified=pub_verified,
        manifest_official_claimed=bool(manifest.official),
        installed_at=installed_at,
    )


@dataclass
class InstalledExtension:
    """Persisted registry record for an installed extension."""

    manifest: ExtensionManifest
    enabled: bool = False
    source: str = "pinned_zip"
    package_sha256: str = ""
    verified_by: str = ""
    granted_permissions: tuple[str, ...] = ()
    allowed_clients: tuple[str, ...] = ()
    approved_tools: tuple[str, ...] = ()
    disabled_tools: tuple[str, ...] = ()
    policy_version: int = EXTENSION_POLICY_UNIFIED
    access_mode: str = "allowlist"
    install_dir: str = ""
    data_dir: str = ""
    previous_version: str = ""
    installed_at: float = 0.0
    updated_at: float = 0.0
    provenance: ExtensionVersionProvenance | None = None
    previous_provenance: ExtensionVersionProvenance | None = None
    dashboard_widget_enabled: bool = False
    disabled_contributions: tuple[str, ...] = ()
    approved_service_providers: tuple[str, ...] = ()
    migrated_from_legacy: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.source = canonical_extension_source(self.source, self.verified_by)
        if self.provenance is None:
            self.provenance = infer_provenance_from_legacy(
                manifest=self.manifest,
                raw_source=self.source,
                verified_by=self.verified_by,
                package_sha256=self.package_sha256,
                installed_at=self.installed_at,
            )

    @property
    def is_trusted_official(self) -> bool:
        """True ONLY when verified as bundled official catalog installation (never forged manifest.official)."""
        if self.source != "bundled_official" or not self.manifest.official:
            return False
        if self.provenance is not None:
            return self.provenance.source == "bundled_official" and self.provenance.verification_method == "bundled_official"
        return True

    def is_tool_globally_enabled(self, tool_name: str) -> bool:
        """Return True unless the tool is globally disabled by the owner."""
        clean = (tool_name or "").strip()
        return bool(clean) and clean not in self.disabled_tools

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "manifest": self.manifest.to_dict(),
            "enabled": self.enabled,
            "source": self.source,
            "package_sha256": self.package_sha256,
            "verified_by": self.verified_by,
            "granted_permissions": list(self.granted_permissions),
            "allowed_clients": list(self.allowed_clients),
            "disabled_tools": list(self.disabled_tools),
            "policy_version": int(self.policy_version),
            "install_dir": self.install_dir,
            "data_dir": self.data_dir,
            "previous_version": self.previous_version,
            "installed_at": self.installed_at,
            "updated_at": self.updated_at,
        }
        if self.provenance is not None:
            payload["provenance"] = self.provenance.to_dict()
        if self.previous_provenance is not None:
            payload["previous_provenance"] = self.previous_provenance.to_dict()
        if self.dashboard_widget_enabled:
            payload["dashboard_widget_enabled"] = True
        if self.disabled_contributions:
            payload["disabled_contributions"] = list(self.disabled_contributions)
        if self.approved_service_providers:
            payload["approved_service_providers"] = list(self.approved_service_providers)
        if int(self.policy_version) < EXTENSION_POLICY_UNIFIED:
            payload["approved_tools"] = list(self.approved_tools)
            payload["access_mode"] = normalize_extension_access_mode(self.access_mode)
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InstalledExtension:
        manifest = ExtensionManifest.from_dict(dict(data.get("manifest") or {}))
        policy_version, allowed_clients, disabled_tools, migrated = migrate_extension_policy(
            manifest,
            raw_policy_version=data.get("policy_version"),
            raw_access_mode=data.get("access_mode"),
            raw_allowed_clients=tuple(str(x) for x in (data.get("allowed_clients") or [])),
            raw_approved_tools=tuple(str(x) for x in (data.get("approved_tools") or [])),
            raw_disabled_tools=tuple(str(x) for x in (data.get("disabled_tools") or [])),
        )
        raw_src = str(data.get("source") or "pinned_zip")
        verified_by = str(data.get("verified_by") or "")
        pkg_sha = str(data.get("package_sha256") or "")
        inst_at = float(data.get("installed_at") or 0.0)
        raw_prov = data.get("provenance")
        prov = (
            ExtensionVersionProvenance.from_dict(raw_prov)
            if isinstance(raw_prov, dict)
            else infer_provenance_from_legacy(
                manifest=manifest,
                raw_source=raw_src,
                verified_by=verified_by,
                package_sha256=pkg_sha,
                installed_at=inst_at,
            )
        )
        raw_prev_prov = data.get("previous_provenance")
        prev_prov = (
            ExtensionVersionProvenance.from_dict(raw_prev_prov)
            if isinstance(raw_prev_prov, dict)
            else None
        )
        return cls(
            manifest=manifest,
            enabled=bool(data.get("enabled", False)),
            source=prov.source,
            package_sha256=pkg_sha,
            verified_by=verified_by,
            granted_permissions=tuple(str(x) for x in (data.get("granted_permissions") or [])),
            allowed_clients=allowed_clients,
            approved_tools=(),
            disabled_tools=disabled_tools,
            policy_version=policy_version,
            access_mode="allowlist",
            install_dir=str(data.get("install_dir") or ""),
            data_dir=str(data.get("data_dir") or ""),
            previous_version=str(data.get("previous_version") or ""),
            installed_at=inst_at,
            updated_at=float(data.get("updated_at") or 0.0),
            provenance=prov,
            previous_provenance=prev_prov,
            dashboard_widget_enabled=bool(data.get("dashboard_widget_enabled", False)),
            disabled_contributions=tuple(
                dict.fromkeys(str(x).strip() for x in (data.get("disabled_contributions") or []) if str(x).strip())
            ),
            approved_service_providers=tuple(
                dict.fromkeys(str(x).strip() for x in (data.get("approved_service_providers") or []) if str(x).strip())
            ),
            migrated_from_legacy=migrated,
        )


@dataclass
class ExtensionRuntimeStatus:
    """Live worker process state for an extension."""

    extension_id: str
    state: str = "stopped"
    pid: int | None = None
    restarts: int = 0
    last_error: str = ""
    ui: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "extension_id": self.extension_id,
            "state": self.state,
            "pid": self.pid,
            "restarts": self.restarts,
            "last_error": self.last_error,
            "ui": dict(self.ui),
        }
