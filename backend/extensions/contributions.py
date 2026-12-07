"""Validated SDK 1.5 declarative Extension Contributions registry and conflict resolver."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from backend.extensions.models import ExtensionManifest, InstalledExtension

ALLOWED_CONTRIBUTION_TYPES = frozenset({
    "home_widget",
    "workspace_action",
    "workspace_section",
    "device_action",
    "device_section",
    "task_view",
    "settings_group",
    "context_menu",
    "command_palette",
    "log_source",
    "diagnostics_provider",
    "standalone_page",
})

CONTRIBUTION_TARGETS: dict[str, tuple[str, ...]] = {
    "home_widget": ("home.extensions_strip",),
    "workspace_action": ("workspaces.context_menu", "workspaces.inspector_actions"),
    "workspace_section": ("workspaces.detail_tabs",),
    "device_action": ("devices.context_menu",),
    "device_section": ("devices.detail_tabs",),
    "task_view": ("tasks.collection_tabs",),
    "settings_group": ("settings.categories",),
    "context_menu": ("workspaces.row", "devices.row", "tasks.row"),
    "command_palette": ("global.command_palette",),
    "log_source": ("logs.sources",),
    "diagnostics_provider": ("diagnostics.providers",),
    "standalone_page": ("extensions.host_page",),
}

_CONTRIB_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
_SAFE_PAGE_REF_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_SEMVER_PREFIX_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def _parse_version_tuple(raw: str) -> tuple[int, int, int] | None:
    m = _SEMVER_PREFIX_RE.match((raw or "").strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


@dataclass(frozen=True)
class ContributionSpec:
    """Validated declarative contribution descriptor belonging to one extension."""

    id: str
    type: str
    target: str
    title: str
    title_ru: str = ""
    title_en: str = ""
    description: str = ""
    description_ru: str = ""
    description_en: str = ""
    icon: str = "extensions"
    order: int = 100
    required_permissions: tuple[str, ...] = ()
    min_core_version: str = ""
    max_core_version: str = ""
    default_enabled: bool = True
    page_id: str = ""
    action_id: str = ""
    extension_id: str = ""
    extension_name: str = ""
    api_version: str = "1.5"
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def full_id(self) -> str:
        return f"{self.extension_id}:{self.id}" if self.extension_id else self.id

    def localized_title(self, lang: str = "ru") -> str:
        if lang == "en" and self.title_en:
            return self.title_en
        if lang == "ru" and self.title_ru:
            return self.title_ru
        return self.title

    def localized_description(self, lang: str = "ru") -> str:
        if lang == "en" and self.description_en:
            return self.description_en
        if lang == "ru" and self.description_ru:
            return self.description_ru
        return self.description


def _validate_core_compat(
    min_ver: str, max_ver: str, core_version: str
) -> tuple[bool, str]:
    core_t = _parse_version_tuple(core_version)
    if core_t is None:
        return True, ""
    if min_ver:
        min_t = _parse_version_tuple(min_ver)
        if min_t is None or core_t < min_t:
            return False, f"Requires MCP App >= {min_ver} (current {core_version})"
    if max_ver:
        max_t = _parse_version_tuple(max_ver)
        if max_t is None or core_t > max_t:
            return False, f"Requires MCP App <= {max_ver} (current {core_version})"
    return True, ""


def parse_manifest_contributions(
    manifest: ExtensionManifest,
    *,
    core_version: str = "1.3.0",
) -> tuple[tuple[ContributionSpec, ...], tuple[dict[str, str], ...]]:
    """Validate declared contributions + synthesize SDK 1.4 entries; degrade unsupported gracefully."""
    from backend.extensions.models import ALLOWED_EXTENSION_PERMISSIONS

    raw_list = list(getattr(manifest, "contributions", ()) or ())
    valid: list[ContributionSpec] = []
    unsupported: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    for raw in raw_list:
        if not isinstance(raw, dict):
            raise ValueError("Contribution entry must be a JSON object")
        cid = str(raw.get("id") or "").strip()
        if not _CONTRIB_ID_RE.match(cid):
            raise ValueError(f"Invalid contribution id: {cid!r}")
        if cid in seen_ids:
            raise ValueError(f"Duplicate contribution id: {cid!r}")
        seen_ids.add(cid)

        ctype = str(raw.get("type") or "").strip()
        target = str(raw.get("target") or "").strip()
        title = str(raw.get("title") or "").strip()
        if not title or len(title) > 120:
            raise ValueError(f"Contribution {cid!r} requires title (1..120 chars)")

        raw_perms = raw.get("required_permissions") or []
        if not isinstance(raw_perms, list) or any(not isinstance(p, str) for p in raw_perms):
            raise ValueError(f"Contribution {cid!r} required_permissions must be a string list")
        req_perms = tuple(p.strip() for p in raw_perms if p.strip())
        for perm in req_perms:
            if perm not in ALLOWED_EXTENSION_PERMISSIONS:
                raise ValueError(f"Contribution {cid!r} uses unknown permission {perm!r}")
            if perm not in manifest.permissions:
                raise ValueError(f"Contribution {cid!r} requires undeclared permission {perm!r}")

        order_raw = raw.get("order", 100)
        if isinstance(order_raw, bool) or not isinstance(order_raw, int):
            raise ValueError(f"Contribution {cid!r} order must be an integer")
        order = max(-1000, min(1000, order_raw))

        min_v = str(raw.get("min_core_version") or "").strip()
        max_v = str(raw.get("max_core_version") or "").strip()

        # Graceful degradation for unsupported types, targets, or core version ranges
        if ctype not in ALLOWED_CONTRIBUTION_TYPES:
            unsupported.append({"id": cid, "type": ctype, "target": target, "reason": f"Unsupported type: {ctype}"})
            continue
        allowed_targets = CONTRIBUTION_TARGETS.get(ctype, ())
        if target not in allowed_targets:
            unsupported.append({"id": cid, "type": ctype, "target": target, "reason": f"Unsupported target: {target}"})
            continue
        compat_ok, compat_reason = _validate_core_compat(min_v, max_v, core_version)
        if not compat_ok:
            unsupported.append({"id": cid, "type": ctype, "target": target, "reason": compat_reason})
            continue

        page_id = str(raw.get("page_id") or "").strip()
        action_id = str(raw.get("action_id") or "").strip()
        if page_id and not _SAFE_PAGE_REF_RE.match(page_id):
            raise ValueError(f"Invalid contribution page_id: {page_id!r}")
        if action_id and not _SAFE_PAGE_REF_RE.match(action_id):
            raise ValueError(f"Invalid contribution action_id: {action_id!r}")

        default_en = bool(raw.get("default_enabled", ctype != "home_widget"))
        if ctype == "home_widget":
            default_en = False  # Home widgets always remain owner opt-in by default

        meta = dict(raw.get("meta") or {}) if isinstance(raw.get("meta"), dict) else {}
        valid.append(
            ContributionSpec(
                id=cid,
                type=ctype,
                target=target,
                title=title,
                title_ru=str(raw.get("title_ru") or "").strip(),
                title_en=str(raw.get("title_en") or "").strip(),
                description=str(raw.get("description") or "").strip(),
                description_ru=str(raw.get("description_ru") or "").strip(),
                description_en=str(raw.get("description_en") or "").strip(),
                icon=str(raw.get("icon") or "extensions").strip()[:32],
                order=order,
                required_permissions=req_perms,
                min_core_version=min_v,
                max_core_version=max_v,
                default_enabled=default_en,
                page_id=page_id,
                action_id=action_id,
                extension_id=manifest.id,
                extension_name=manifest.name,
                api_version=manifest.api_version,
                meta=meta,
            )
        )

    # SDK 1.4 backward compatibility: synthesize contributions from ui_pages & dashboard_widget
    existing_pages = {(c.type, c.page_id or c.id) for c in valid}
    for idx, page in enumerate(manifest.ui_pages):
        if ("standalone_page", page.id) not in existing_pages and page.id not in seen_ids:
            seen_ids.add(page.id)
            valid.append(
                ContributionSpec(
                    id=page.id,
                    type="standalone_page",
                    target="extensions.host_page",
                    title=page.title,
                    title_ru=page.title_ru,
                    title_en=page.title_en,
                    description=page.description,
                    description_ru=page.description_ru,
                    description_en=page.description_en,
                    icon=page.icon,
                    order=100 + idx,
                    required_permissions=page.required_permissions,
                    default_enabled=True,
                    page_id=page.id,
                    extension_id=manifest.id,
                    extension_name=manifest.name,
                    api_version=manifest.api_version,
                )
            )
        cmd_id = f"cmd_{page.id}"[:48]
        if ("command_palette", page.id) not in existing_pages and cmd_id not in seen_ids:
            seen_ids.add(cmd_id)
            valid.append(
                ContributionSpec(
                    id=cmd_id,
                    type="command_palette",
                    target="global.command_palette",
                    title=page.title,
                    title_ru=page.title_ru,
                    title_en=page.title_en,
                    description=page.description,
                    description_ru=page.description_ru,
                    description_en=page.description_en,
                    icon=page.icon,
                    order=100 + idx,
                    required_permissions=page.required_permissions,
                    default_enabled=True,
                    page_id=page.id,
                    extension_id=manifest.id,
                    extension_name=manifest.name,
                    api_version=manifest.api_version,
                )
            )

    if manifest.dashboard_widget is not None:
        w = manifest.dashboard_widget
        wid_key = f"widget_{w.id}"[:48]
        if not any(c.type == "home_widget" for c in valid) and wid_key not in seen_ids:
            seen_ids.add(wid_key)
            valid.append(
                ContributionSpec(
                    id=wid_key,
                    type="home_widget",
                    target="home.extensions_strip",
                    title=w.title,
                    title_ru=w.title_ru,
                    title_en=w.title_en,
                    order=200,
                    required_permissions=w.required_permissions,
                    default_enabled=False,
                    page_id=w.id,
                    extension_id=manifest.id,
                    extension_name=manifest.name,
                    api_version=manifest.api_version,
                )
            )

    return tuple(valid), tuple(unsupported)


class ExtensionContributionRegistry:
    """In-memory active contribution registry with deterministic conflict sorting and clean teardown."""

    def __init__(self, *, core_version: str = "1.3.0") -> None:
        self._core_version = core_version
        self._active: list[ContributionSpec] = []
        self._unsupported: dict[str, list[dict[str, str]]] = {}

    def clear(self) -> None:
        self._active.clear()
        self._unsupported.clear()

    def sync(
        self,
        extensions: list[InstalledExtension],
        *,
        revoked_checker: Any = None,
        trust_error_checker: Any = None,
    ) -> None:
        active: list[ContributionSpec] = []
        unsupported: dict[str, list[dict[str, str]]] = {}
        for ext in extensions:
            eid = ext.manifest.id
            specs, unsup = parse_manifest_contributions(ext.manifest, core_version=self._core_version)
            if unsup:
                unsupported[eid] = list(unsup)
            if not ext.enabled:
                continue
            if callable(trust_error_checker) and trust_error_checker(ext):
                continue
            if callable(revoked_checker) and revoked_checker(ext):
                continue
            granted = set(ext.granted_permissions)
            disabled_c = set(getattr(ext, "disabled_contributions", ()) or ())
            for spec in specs:
                if spec.id in disabled_c:
                    continue
                if spec.type == "home_widget" and not getattr(ext, "dashboard_widget_enabled", False):
                    continue
                if not spec.default_enabled and spec.id in disabled_c:
                    continue
                if not set(spec.required_permissions).issubset(granted):
                    continue
                active.append(spec)
        active.sort(key=lambda c: (c.order, c.extension_id, c.id))
        self._active = active
        self._unsupported = unsupported

    def for_slot(self, contribution_type: str, target: str = "") -> list[ContributionSpec]:
        return [
            spec
            for spec in self._active
            if spec.type == contribution_type and (not target or spec.target == target)
        ]

    def all_active(self) -> list[ContributionSpec]:
        return list(self._active)

    def unsupported_for(self, ext_id: str) -> list[dict[str, str]]:
        return list(self._unsupported.get(ext_id, ()))
