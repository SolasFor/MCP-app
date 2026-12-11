"""Strict, versioned, fail-closed schema validation for Extension SDK 1.4 declarative native UI."""
from __future__ import annotations

import json
import math
import re
from typing import Any

from app.core.redaction import SecretRedactor

UI_SCHEMA_VERSION = "1.4"
SUPPORTED_UI_SCHEMA_VERSIONS = frozenset({"1.4", "1.5", "1.6"})
MAX_ISLAND_EVENT_BYTES = 8_192
MAX_PAGE_ACTIVITY_BYTES = 4_096
ALLOWED_ISLAND_EXTENSION_STATES = frozenset({
    "running",
    "background_task",
    "agent_working",
    "completed",
    "error",
    "clear",
})
FORBIDDEN_ISLAND_EXTENSION_STATES = frozenset({
    "awaiting_confirmation",
    "approval_required",
    "system_confirm",
    "client_connecting",
    "connection_lost",
})
ALLOWED_PAGE_ACTIVITY_STATES = frozenset({"none", "active", "attention", "error"})

MAX_PAYLOAD_BYTES = 262_144
MAX_ACTION_PAYLOAD_BYTES = 65_536
MAX_TREE_DEPTH = 6
MAX_TOTAL_NODES = 160
MAX_TITLE_LEN = 120
MAX_TEXT_LEN = 2000
MAX_OUTPUT_TEXT_LEN = 16_000
MAX_TABLE_COLS = 10
MAX_TABLE_ROWS = 200
MAX_CHART_SERIES = 3
MAX_CHART_POINTS = 120
MAX_FORM_FIELDS = 24
MAX_SELECT_OPTIONS = 100
MAX_TABS = 8
MAX_LOG_LINES = 200
MAX_LIST_ITEMS = 64
MAX_OUTPUT_TURNS = 16
MAX_STRING_LIST_ITEMS = 64
MIN_REFRESH_INTERVAL_MS = 1000
MAX_REFRESH_INTERVAL_MS = 60_000

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

ALLOWED_NODE_TYPES = frozenset({
    "page",
    "tabs",
    "tab",
    "section",
    "divider",
    "list",
    "output_block",
    "status",
    "metric",
    "chart",
    "table",
    "notice",
    "field",
    "form",
    "action",
    "progress",
    "log_view",
    "empty",
    "error",
    "loading",
})
ALLOWED_FIELD_TYPES = frozenset({"text", "textarea", "select", "toggle", "number", "path_readonly"})
ALLOWED_TONES = frozenset({"neutral", "ok", "warn", "err", "accent"})
ALLOWED_ACTION_VARIANTS = frozenset({"primary", "secondary", "danger", "ghost"})
ALLOWED_CHART_KINDS = frozenset({"sparkline", "bar"})
ALLOWED_LIST_VARIANTS = frozenset({"plain", "cards"})
ALLOWED_STATUS_STYLES = frozenset({"badge", "text"})
ALLOWED_ICONS = frozenset({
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
    "bot",
    "device",
    "folder",
    "puzzle",
    "task",
    "shield",
    "search",
    "check",
    "sun",
    "moon",
    "warning",
    "info",
    "copy",
    "chevron-right",
    "refresh",
    "plus",
    "trash",
    "edit",
    "key",
    "power",
    "terminal",
    "monitor",
    "send",
    "pause",
    "more",
    "play",
    "stop",
    "close",
    "pin",
    "activity",
})
FORBIDDEN_KEYS = frozenset({
    "html",
    "raw_html",
    "script",
    "javascript",
    "url",
    "href",
    "src",
    "command",
    "shell",
    "python",
    "eval",
    "style",
    "qss",
    "qwidget",
    "pyqt",
    "pyside",
    "import_module",
    "pin_page",
    "unpin_page",
    "sidebar_order",
    "pinned_pages",
    "auto_pin",
    "force_pinned",
    "system_confirm",
    "grant_permission",
})


class UiSchemaError(ValueError):
    """Raised when an extension declarative UI payload violates SDK 1.4 schema or security bounds."""


def validate_ui_id(raw: Any, *, field_name: str = "id") -> str:
    if not isinstance(raw, str):
        raise UiSchemaError(f"Field {field_name!r} must be a string")
    clean = raw.strip()
    if not _SLUG_RE.match(clean):
        raise UiSchemaError(f"Invalid UI identifier for {field_name!r}: {raw!r}")
    return clean


def validate_ui_icon(raw: Any, *, default: str = "extensions") -> str:
    if raw is None or raw == "":
        return default
    if not isinstance(raw, str):
        raise UiSchemaError("UI icon must be a string")
    clean = raw.strip().lower()
    if clean not in ALLOWED_ICONS:
        raise UiSchemaError(f"Unsupported UI icon: {raw!r}")
    return clean


def _reject_forbidden_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k).strip().lower()
            if key_str in FORBIDDEN_KEYS:
                raise UiSchemaError(f"Forbidden UI payload key: {k!r}")
            _reject_forbidden_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            _reject_forbidden_keys(item)


def _enforce_byte_limit(payload: Any, limit: int, label: str) -> None:
    try:
        raw_bytes = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise UiSchemaError(f"Non-serializable {label} payload: {exc}") from exc
    if len(raw_bytes) > limit:
        raise UiSchemaError(f"{label} exceeds size limit ({len(raw_bytes)} > {limit} bytes)")


def _clean_text(
    raw: Any,
    *,
    field_name: str,
    max_len: int = MAX_TEXT_LEN,
    allow_multiline: bool = False,
    required: bool = False,
    redactor: SecretRedactor | None = None,
) -> str:
    if raw is None:
        if required:
            raise UiSchemaError(f"Missing required text field {field_name!r}")
        return ""
    if isinstance(raw, bool) or not isinstance(raw, str):
        raise UiSchemaError(f"Field {field_name!r} must be a string")
    filtered_chars: list[str] = []
    for ch in raw:
        code = ord(ch)
        if code == 127 or (code < 32 and not (allow_multiline and ch in ("\n", "\t"))):
            continue
        filtered_chars.append(ch)
    clean = "".join(filtered_chars).strip()
    if redactor is not None and clean:
        clean = redactor.redact_text(clean)
    if len(clean) > max_len:
        clean = clean[: max_len - 1] + "…"
    if required and not clean:
        raise UiSchemaError(f"Field {field_name!r} cannot be empty")
    return clean


def _clean_number(raw: Any, *, field_name: str, allow_none: bool = False) -> float | None:
    if raw is None:
        if allow_none:
            return None
        raise UiSchemaError(f"Field {field_name!r} must be a number")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise UiSchemaError(f"Field {field_name!r} must be a number")
    val = float(raw)
    if not math.isfinite(val):
        raise UiSchemaError(f"Field {field_name!r} must be a finite number")
    return val


def _clean_tone(raw: Any, default: str = "neutral") -> str:
    if raw is None or raw == "":
        return default
    if not isinstance(raw, str) or raw.strip() not in ALLOWED_TONES:
        raise UiSchemaError(f"Unsupported UI tone: {raw!r}")
    return raw.strip()


def _clean_confirm(raw: Any, *, redactor: SecretRedactor | None) -> dict[str, str] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise UiSchemaError("Action 'confirm' must be an object")
    title = _clean_text(raw.get("title"), field_name="confirm.title", max_len=MAX_TITLE_LEN, redactor=redactor)
    message = _clean_text(
        raw.get("message"),
        field_name="confirm.message",
        max_len=500,
        allow_multiline=True,
        required=True,
        redactor=redactor,
    )
    return {"title": title, "message": message}


def _clean_refresh_ms(raw: Any) -> int:
    if raw is None or raw == 0:
        return 0
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise UiSchemaError("refresh_interval_ms must be an integer")
    if not (MIN_REFRESH_INTERVAL_MS <= raw <= MAX_REFRESH_INTERVAL_MS):
        raise UiSchemaError(
            f"refresh_interval_ms must be 0 or {MIN_REFRESH_INTERVAL_MS}..{MAX_REFRESH_INTERVAL_MS}"
        )
    return raw


def validate_action_payload(payload: Any) -> dict[str, Any]:
    """Validate flat key-value payload sent from native GUI widgets to worker ui.action."""
    if payload is None:
        return {}
    if not isinstance(payload, dict):
        raise UiSchemaError("UI action payload must be an object")
    _reject_forbidden_keys(payload)
    _enforce_byte_limit(payload, MAX_ACTION_PAYLOAD_BYTES, "ui.action payload")
    out: dict[str, Any] = {}
    if len(payload) > 64:
        raise UiSchemaError("UI action payload has too many keys")
    for raw_k, raw_v in payload.items():
        key = validate_ui_id(raw_k, field_name="payload_key")
        if isinstance(raw_v, (str, int, float, bool)) or raw_v is None:
            if isinstance(raw_v, float) and not math.isfinite(raw_v):
                raise UiSchemaError(f"Non-finite float in action payload field {key!r}")
            if isinstance(raw_v, str) and len(raw_v) > MAX_OUTPUT_TEXT_LEN:
                raise UiSchemaError(f"Payload string too long for {key!r}")
            out[key] = raw_v
        elif isinstance(raw_v, list):
            if len(raw_v) > MAX_STRING_LIST_ITEMS:
                raise UiSchemaError(f"Payload list too long for {key!r}")
            clean_list: list[str] = []
            for item in raw_v:
                if not isinstance(item, str) or len(item) > 512:
                    raise UiSchemaError(f"Invalid list item in payload {key!r}")
                clean_list.append(item)
            out[key] = clean_list
        else:
            raise UiSchemaError(f"Unsupported value type in action payload for {key!r}")
    return out


class _TreeValidator:
    def __init__(self, redactor: SecretRedactor | None) -> None:
        self.redactor = redactor
        self.count = 0

    def _next_node(self, node: Any, depth: int) -> dict[str, Any]:
        if depth > MAX_TREE_DEPTH:
            raise UiSchemaError(f"UI tree depth exceeds limit ({MAX_TREE_DEPTH})")
        self.count += 1
        if self.count > MAX_TOTAL_NODES:
            raise UiSchemaError(f"UI tree node count exceeds limit ({MAX_TOTAL_NODES})")
        if not isinstance(node, dict):
            raise UiSchemaError("UI node must be an object")
        return node

    def _validate_children(self, raw_children: Any, depth: int) -> list[dict[str, Any]]:
        if raw_children is None:
            return []
        if not isinstance(raw_children, list):
            raise UiSchemaError("Node 'children' must be a list")
        return [self.validate_node(child, depth + 1) for child in raw_children]

    def _validate_select_options(self, raw_opts: Any, *, field_label: str) -> list[dict[str, str]]:
        if not isinstance(raw_opts, list) or len(raw_opts) > MAX_SELECT_OPTIONS:
            raise UiSchemaError(f"Select field {field_label!r} options invalid or exceed {MAX_SELECT_OPTIONS}")
        options: list[dict[str, str]] = []
        for opt in raw_opts:
            if isinstance(opt, dict):
                ov = _clean_text(opt.get("value"), field_name="option.value", max_len=256, required=True, redactor=self.redactor)
                ol = _clean_text(opt.get("label") or ov, field_name="option.label", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor)
                options.append({"value": ov, "label": ol})
            elif isinstance(opt, str) and opt.strip():
                ov = _clean_text(opt, field_name="option", max_len=256, required=True, redactor=self.redactor)
                options.append({"value": ov, "label": ov})
            else:
                raise UiSchemaError("Select option must be a string or {value, label}")
        return options

    def _validate_field(self, node: dict[str, Any]) -> dict[str, Any]:
        fid = validate_ui_id(node.get("id"), field_name="field.id")
        if fid in FORBIDDEN_KEYS:
            raise UiSchemaError(f"Forbidden field id: {fid!r}")
        ftype = str(node.get("field_type") or "").strip()
        if ftype not in ALLOWED_FIELD_TYPES:
            raise UiSchemaError(f"Unsupported field_type: {ftype!r}")
        label = _clean_text(node.get("label"), field_name="field.label", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor)
        help_text = _clean_text(node.get("help_text"), field_name="field.help_text", max_len=300, redactor=self.redactor)
        placeholder = _clean_text(node.get("placeholder"), field_name="field.placeholder", max_len=120, redactor=self.redactor)
        required = bool(node.get("required", False))
        disabled = bool(node.get("disabled", False))
        col_span = node.get("col_span", 1)
        if isinstance(col_span, bool) or col_span not in (1, 2):
            raise UiSchemaError("field.col_span must be 1 or 2")
        raw_val = node.get("value")
        out: dict[str, Any] = {
            "type": "field",
            "id": fid,
            "field_type": ftype,
            "label": label,
            "help_text": help_text,
            "placeholder": placeholder,
            "required": required,
            "disabled": disabled,
            "col_span": int(col_span),
            "hide_label": bool(node.get("hide_label", False)),
        }
        if ftype == "toggle":
            if raw_val is None:
                out["value"] = False
            elif isinstance(raw_val, bool):
                out["value"] = raw_val
            else:
                raise UiSchemaError(f"Toggle field {fid!r} requires boolean value")
        elif ftype == "number":
            min_v = _clean_number(node.get("min_value"), field_name="field.min_value", allow_none=True)
            max_v = _clean_number(node.get("max_value"), field_name="field.max_value", allow_none=True)
            step_v = _clean_number(node.get("step", 1), field_name="field.step", allow_none=False)
            val_num = _clean_number(0 if raw_val is None else raw_val, field_name="field.value", allow_none=False)
            assert val_num is not None and step_v is not None
            if step_v <= 0:
                raise UiSchemaError("Number field step must be > 0")
            if min_v is not None and max_v is not None and min_v > max_v:
                raise UiSchemaError("Number field min_value > max_value")
            out.update({"value": int(val_num), "min_value": min_v, "max_value": max_v, "step": int(step_v)})
        elif ftype == "select":
            out["options"] = self._validate_select_options(node.get("options") or [], field_label=fid)
            out["value"] = _clean_text(raw_val, field_name="field.value", max_len=256, redactor=self.redactor)
            dep = str(node.get("depends_on") or "").strip()
            if dep:
                out["depends_on"] = validate_ui_id(dep, field_name="field.depends_on")
            raw_map = node.get("options_map")
            if raw_map is not None:
                if not isinstance(raw_map, dict) or len(raw_map) > 16:
                    raise UiSchemaError(f"Select field {fid!r} options_map must be an object with <= 16 entries")
                clean_map: dict[str, list[dict[str, str]]] = {}
                for mk, mv in raw_map.items():
                    clean_mk = _clean_text(str(mk), field_name="options_map.key", max_len=128, required=True, redactor=self.redactor)
                    clean_map[clean_mk] = self._validate_select_options(mv, field_label=f"{fid}.{clean_mk}")
                out["options_map"] = clean_map
        else:
            max_len_limit = MAX_OUTPUT_TEXT_LEN if ftype == "textarea" else MAX_TEXT_LEN
            out["value"] = _clean_text(
                raw_val,
                field_name="field.value",
                max_len=max_len_limit,
                allow_multiline=(ftype == "textarea"),
                redactor=self.redactor,
            )
            max_len = node.get("max_length")
            if max_len is not None:
                if isinstance(max_len, bool) or not isinstance(max_len, int) or not (1 <= max_len <= max_len_limit):
                    raise UiSchemaError("Invalid field.max_length")
                out["max_length"] = max_len
        return out

    def _validate_action(self, node: dict[str, Any]) -> dict[str, Any]:
        aid = validate_ui_id(node.get("id") if node.get("id") is not None else node.get("action_id"), field_name="action.id")
        label = _clean_text(node.get("label"), field_name="action.label", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor)
        variant = str(node.get("variant") or "secondary").strip()
        if variant not in ALLOWED_ACTION_VARIANTS:
            raise UiSchemaError(f"Unsupported action variant: {variant!r}")
        icon = validate_ui_icon(node.get("icon"), default="") if node.get("icon") else ""
        dangerous = bool(node.get("dangerous", False) or variant == "danger")
        confirm = _clean_confirm(node.get("confirm"), redactor=self.redactor)
        payload = validate_action_payload(node.get("payload"))
        return {
            "type": "action",
            "id": aid,
            "label": label,
            "variant": variant,
            "icon": icon,
            "icon_only": bool(node.get("icon_only", False)),
            "tooltip": _clean_text(node.get("tooltip"), field_name="action.tooltip", max_len=240, redactor=self.redactor),
            "disabled": bool(node.get("disabled", False)),
            "dangerous": dangerous,
            "confirm": confirm,
            "payload": payload,
        }

    def _validate_action_list(self, raw_actions: Any, *, field_name: str, limit: int) -> list[dict[str, Any]]:
        if raw_actions is None:
            return []
        if not isinstance(raw_actions, list) or len(raw_actions) > limit:
            raise UiSchemaError(f"{field_name} must be a list of <= {limit} actions")
        out: list[dict[str, Any]] = []
        for item in raw_actions:
            if not isinstance(item, dict):
                raise UiSchemaError(f"{field_name} entries must be action objects")
            out.append(self._validate_action(item))
        return out

    def _validate_chart(self, node: dict[str, Any]) -> dict[str, Any]:
        kind = str(node.get("kind") or "sparkline").strip()
        if kind not in ALLOWED_CHART_KINDS:
            raise UiSchemaError(f"Unsupported chart kind: {kind!r}")
        title = _clean_text(node.get("title"), field_name="chart.title", max_len=MAX_TITLE_LEN, redactor=self.redactor)
        unit = _clean_text(node.get("unit"), field_name="chart.unit", max_len=24, redactor=self.redactor)
        empty_message = _clean_text(node.get("empty_message"), field_name="chart.empty_message", max_len=200, redactor=self.redactor)
        raw_series = node.get("series") or []
        if not isinstance(raw_series, list) or len(raw_series) > MAX_CHART_SERIES:
            raise UiSchemaError(f"Chart series must contain 0..{MAX_CHART_SERIES} series")
        series: list[dict[str, Any]] = []
        for s in raw_series:
            if not isinstance(s, dict):
                raise UiSchemaError("Chart series entry must be an object")
            sname = _clean_text(s.get("name"), field_name="series.name", max_len=MAX_TITLE_LEN, redactor=self.redactor)
            tone = _clean_tone(s.get("tone"), default="accent")
            raw_pts = s.get("points") or []
            if not isinstance(raw_pts, list) or len(raw_pts) > MAX_CHART_POINTS:
                raise UiSchemaError(f"Chart series points must be a list of <= {MAX_CHART_POINTS} numbers")
            pts: list[float] = []
            for p in raw_pts:
                num = _clean_number(p, field_name="series.point", allow_none=False)
                assert num is not None
                pts.append(num)
            series.append({"name": sname, "tone": tone, "points": pts})
        return {
            "type": "chart",
            "title": title,
            "kind": kind,
            "unit": unit,
            "empty_message": empty_message,
            "series": series,
        }

    def _validate_table(self, node: dict[str, Any]) -> dict[str, Any]:
        raw_cols = node.get("columns")
        if not isinstance(raw_cols, list) or not (1 <= len(raw_cols) <= MAX_TABLE_COLS):
            raise UiSchemaError(f"Table columns must contain 1..{MAX_TABLE_COLS} columns")
        columns: list[str] = []
        for c in raw_cols:
            if isinstance(c, dict):
                columns.append(_clean_text(c.get("label") or c.get("id"), field_name="table.column", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor))
            else:
                columns.append(_clean_text(c, field_name="table.column", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor))
        raw_rows = node.get("rows") or []
        if not isinstance(raw_rows, list) or len(raw_rows) > MAX_TABLE_ROWS:
            raise UiSchemaError(f"Table rows must contain 0..{MAX_TABLE_ROWS} rows")
        rows: list[dict[str, Any]] = []
        for r in raw_rows:
            tone = ""
            if isinstance(r, dict):
                cells_raw = r.get("cells")
                if r.get("tone"):
                    tone = _clean_tone(r.get("tone"))
            elif isinstance(r, list):
                cells_raw = r
            else:
                raise UiSchemaError("Table row must be a list or {cells, tone?}")
            if not isinstance(cells_raw, list) or len(cells_raw) != len(columns):
                raise UiSchemaError("Table row cell count must match column count")
            cells = [
                _clean_text(str(cell) if cell is not None else "", field_name="table.cell", max_len=400, redactor=self.redactor)
                for cell in cells_raw
            ]
            rows.append({"cells": cells, "tone": tone})
        empty_message = _clean_text(node.get("empty_message"), field_name="table.empty_message", max_len=240, redactor=self.redactor)
        max_h = node.get("max_height")
        clean_h = None
        if max_h is not None:
            if isinstance(max_h, bool) or not isinstance(max_h, int) or not (100 <= max_h <= 640):
                raise UiSchemaError("Table max_height must be 100..640")
            clean_h = max_h
        return {
            "type": "table",
            "columns": columns,
            "rows": rows,
            "empty_message": empty_message,
            "max_height": clean_h,
        }

    def _validate_list(self, node: dict[str, Any]) -> dict[str, Any]:
        lid = validate_ui_id(node.get("id"), field_name="list.id") if node.get("id") else ""
        title = _clean_text(node.get("title"), field_name="list.title", max_len=MAX_TITLE_LEN, redactor=self.redactor)
        variant = str(node.get("variant") or "cards").strip().lower()
        if variant not in ALLOWED_LIST_VARIANTS:
            raise UiSchemaError(f"Unsupported list variant: {variant!r}")
        header_actions = self._validate_action_list(node.get("header_actions"), field_name="list.header_actions", limit=4)
        header_menu = self._validate_action_list(node.get("header_menu"), field_name="list.header_menu", limit=8)
        empty_title = _clean_text(node.get("empty_title"), field_name="list.empty_title", max_len=MAX_TITLE_LEN, redactor=self.redactor)
        empty_desc = _clean_text(node.get("empty_description"), field_name="list.empty_description", max_len=300, redactor=self.redactor)
        raw_items = node.get("items") or []
        if not isinstance(raw_items, list) or len(raw_items) > MAX_LIST_ITEMS:
            raise UiSchemaError(f"List items must be a list of <= {MAX_LIST_ITEMS} entries")
        items: list[dict[str, Any]] = []
        for idx, raw_item in enumerate(raw_items):
            if not isinstance(raw_item, dict):
                raise UiSchemaError("List item must be an object")
            iid = validate_ui_id(raw_item.get("id") or f"item_{idx}", field_name="list.item.id")
            ititle = _clean_text(raw_item.get("title"), field_name="list.item.title", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor)
            isub = _clean_text(raw_item.get("subtitle"), field_name="list.item.subtitle", max_len=240, redactor=self.redactor)
            imeta = _clean_text(raw_item.get("meta"), field_name="list.item.meta", max_len=240, redactor=self.redactor)
            istatus = _clean_text(raw_item.get("status"), field_name="list.item.status", max_len=80, redactor=self.redactor)
            istyle = str(raw_item.get("status_style") or "badge").strip().lower()
            if istyle not in ALLOWED_STATUS_STYLES:
                raise UiSchemaError(f"Unsupported list item status_style: {istyle!r}")
            itone = _clean_tone(raw_item.get("tone"), default="neutral")
            iicon = validate_ui_icon(raw_item.get("icon"), default="") if raw_item.get("icon") else ""
            aid = validate_ui_id(raw_item.get("action_id"), field_name="list.item.action_id") if raw_item.get("action_id") else ""
            apayload = validate_action_payload(raw_item.get("action_payload"))
            menu_acts = self._validate_action_list(raw_item.get("menu_actions"), field_name="list.item.menu_actions", limit=8)
            items.append({
                "id": iid,
                "title": ititle,
                "subtitle": isub,
                "meta": imeta,
                "status": istatus,
                "status_style": istyle,
                "tone": itone,
                "icon": iicon,
                "selected": bool(raw_item.get("selected", False)),
                "chevron": bool(raw_item.get("chevron", False)),
                "action_id": aid,
                "action_payload": apayload,
                "menu_actions": menu_acts,
            })
        return {
            "type": "list",
            "id": lid,
            "title": title,
            "variant": variant,
            "header_actions": header_actions,
            "header_menu": header_menu,
            "empty_title": empty_title,
            "empty_description": empty_desc,
            "items": items,
        }

    def _validate_output_block(self, node: dict[str, Any]) -> dict[str, Any]:
        title = _clean_text(node.get("title"), field_name="output_block.title", max_len=MAX_TITLE_LEN, redactor=self.redactor)
        subtitle = _clean_text(node.get("subtitle"), field_name="output_block.subtitle", max_len=240, redactor=self.redactor)
        status = _clean_text(node.get("status"), field_name="output_block.status", max_len=80, redactor=self.redactor)
        tone = _clean_tone(node.get("tone"), default="neutral")
        text = _clean_text(
            node.get("text"),
            field_name="output_block.text",
            max_len=MAX_OUTPUT_TEXT_LEN,
            allow_multiline=True,
            redactor=self.redactor,
        )
        copy_text = _clean_text(
            node.get("copy_text"),
            field_name="output_block.copy_text",
            max_len=MAX_OUTPUT_TEXT_LEN,
            allow_multiline=True,
            redactor=self.redactor,
        )
        copy_label = _clean_text(node.get("copy_label"), field_name="output_block.copy_label", max_len=64, redactor=self.redactor)
        actions = self._validate_action_list(node.get("actions"), field_name="output_block.actions", limit=4)
        raw_turns = node.get("turns") or []
        if not isinstance(raw_turns, list) or len(raw_turns) > MAX_OUTPUT_TURNS:
            raise UiSchemaError(f"output_block turns must be a list of <= {MAX_OUTPUT_TURNS} entries")
        turns: list[dict[str, str]] = []
        for t in raw_turns:
            if not isinstance(t, dict):
                raise UiSchemaError("output_block turn entry must be an object")
            turns.append({
                "prompt": _clean_text(t.get("prompt"), field_name="turn.prompt", max_len=4000, allow_multiline=True, redactor=self.redactor),
                "response": _clean_text(t.get("response"), field_name="turn.response", max_len=12000, allow_multiline=True, redactor=self.redactor),
                "state": _clean_text(t.get("state"), field_name="turn.state", max_len=64, redactor=self.redactor),
                "meta": _clean_text(t.get("meta"), field_name="turn.meta", max_len=200, redactor=self.redactor),
                "tone": _clean_tone(t.get("tone"), default="neutral"),
            })
        return {
            "type": "output_block",
            "title": title,
            "subtitle": subtitle,
            "status": status,
            "tone": tone,
            "text": text,
            "copy_text": copy_text,
            "copy_label": copy_label,
            "actions": actions,
            "turns": turns,
        }

    def validate_node(self, raw: Any, depth: int = 0) -> dict[str, Any]:
        node = self._next_node(raw, depth)
        ntype = str(node.get("type") or "").strip()
        if ntype not in ALLOWED_NODE_TYPES:
            raise UiSchemaError(f"Unsupported UI node type: {ntype!r}")

        if ntype == "page":
            title = _clean_text(node.get("title"), field_name="page.title", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor)
            subtitle = _clean_text(node.get("subtitle"), field_name="page.subtitle", max_len=300, redactor=self.redactor)
            refresh_ms = _clean_refresh_ms(node.get("refresh_interval_ms", 0))
            ver = str(node.get("ui_schema_version") or UI_SCHEMA_VERSION).strip()
            if ver not in SUPPORTED_UI_SCHEMA_VERSIONS:
                ver = UI_SCHEMA_VERSION
            icon = validate_ui_icon(node.get("icon"), default="") if node.get("icon") else ""
            raw_hs = node.get("header_status")
            header_status: dict[str, str] | None = None
            if raw_hs is not None:
                if not isinstance(raw_hs, dict):
                    raise UiSchemaError("page.header_status must be an object")
                header_status = {
                    "label": _clean_text(
                        raw_hs.get("label") if raw_hs.get("label") is not None else raw_hs.get("text"),
                        field_name="header_status.label",
                        max_len=64,
                        required=True,
                        redactor=self.redactor,
                    ),
                    "tone": _clean_tone(raw_hs.get("tone"), default="neutral"),
                }
            header_actions = self._validate_action_list(node.get("header_actions"), field_name="page.header_actions", limit=4)
            page_out: dict[str, Any] = {
                "type": "page",
                "ui_schema_version": ver,
                "title": title,
                "subtitle": subtitle,
                "icon": icon,
                "compact_header": bool(node.get("compact_header", False)),
                "header_status": header_status,
                "header_actions": header_actions,
                "refresh_interval_ms": refresh_ms,
                "children": self._validate_children(node.get("children"), depth),
            }
            raw_act = node.get("page_activity")
            if raw_act is not None:
                if not isinstance(raw_act, dict):
                    raise UiSchemaError("page.page_activity must be an object")
                st = str(raw_act.get("state") or "none").strip().lower()
                if st not in ALLOWED_PAGE_ACTIVITY_STATES:
                    raise UiSchemaError(f"Unsupported page_activity.state: {st!r}")
                cnt_raw = raw_act.get("count", 0)
                if isinstance(cnt_raw, bool) or not isinstance(cnt_raw, int) or not (0 <= cnt_raw <= 99):
                    raise UiSchemaError("page_activity.count must be an integer 0..99")
                page_out["page_activity"] = {
                    "state": st,
                    "count": cnt_raw,
                    "tooltip": _clean_text(raw_act.get("tooltip"), field_name="page_activity.tooltip", max_len=100, redactor=self.redactor),
                }
            return page_out
        if ntype == "divider":
            return {"type": "divider"}
        if ntype == "list":
            return self._validate_list(node)
        if ntype == "output_block":
            return self._validate_output_block(node)
        if ntype == "tabs":
            children = self._validate_children(node.get("children"), depth)
            if not (1 <= len(children) <= MAX_TABS) or any(c.get("type") != "tab" for c in children):
                raise UiSchemaError(f"Tabs node must contain 1..{MAX_TABS} 'tab' children")
            active_id = str(node.get("active_tab_id") or "").strip()
            if active_id:
                active_id = validate_ui_id(active_id, field_name="tabs.active_tab_id")
            return {"type": "tabs", "active_tab_id": active_id, "children": children}
        if ntype == "tab":
            tid = validate_ui_id(node.get("id"), field_name="tab.id")
            title = _clean_text(node.get("title"), field_name="tab.title", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor)
            badge = _clean_text(node.get("badge"), field_name="tab.badge", max_len=24, redactor=self.redactor)
            return {"type": "tab", "id": tid, "title": title, "badge": badge, "children": self._validate_children(node.get("children"), depth)}
        if ntype == "section":
            title = _clean_text(node.get("title"), field_name="section.title", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor)
            subtitle = _clean_text(node.get("subtitle"), field_name="section.subtitle", max_len=300, redactor=self.redactor)
            return {
                "type": "section",
                "title": title,
                "subtitle": subtitle,
                "flat": bool(node.get("flat", False)),
                "collapsible": bool(node.get("collapsible", False)),
                "collapsed": bool(node.get("collapsed", False)),
                "header_actions": self._validate_action_list(node.get("header_actions"), field_name="section.header_actions", limit=4),
                "header_menu": self._validate_action_list(node.get("header_menu"), field_name="section.header_menu", limit=8),
                "children": self._validate_children(node.get("children"), depth),
            }
        if ntype == "status":
            return {
                "type": "status",
                "label": _clean_text(node.get("label"), field_name="status.label", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor),
                "value": _clean_text(node.get("value"), field_name="status.value", max_len=240, required=True, redactor=self.redactor),
                "tone": _clean_tone(node.get("tone"), default="neutral"),
                "detail": _clean_text(node.get("detail"), field_name="status.detail", max_len=400, redactor=self.redactor),
            }
        if ntype == "metric":
            prog = _clean_number(node.get("progress"), field_name="metric.progress", allow_none=True)
            if prog is not None and not (0.0 <= prog <= 100.0):
                raise UiSchemaError("metric.progress must be within 0..100")
            return {
                "type": "metric",
                "label": _clean_text(node.get("label"), field_name="metric.label", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor),
                "value": _clean_text(node.get("value"), field_name="metric.value", max_len=120, required=True, redactor=self.redactor),
                "hint": _clean_text(node.get("hint"), field_name="metric.hint", max_len=240, redactor=self.redactor),
                "tone": _clean_tone(node.get("tone"), default="neutral"),
                "progress": prog,
            }
        if ntype == "chart":
            return self._validate_chart(node)
        if ntype == "table":
            return self._validate_table(node)
        if ntype == "notice":
            return {
                "type": "notice",
                "title": _clean_text(node.get("title"), field_name="notice.title", max_len=MAX_TITLE_LEN, redactor=self.redactor),
                "message": _clean_text(node.get("message"), field_name="notice.message", max_len=MAX_TEXT_LEN, allow_multiline=True, required=True, redactor=self.redactor),
                "tone": _clean_tone(node.get("tone"), default="neutral"),
            }
        if ntype == "field":
            return self._validate_field(node)
        if ntype == "form":
            fid = validate_ui_id(node.get("id") or node.get("action_id"), field_name="form.id")
            action_id = validate_ui_id(node.get("action_id"), field_name="form.action_id")
            raw_fields = node.get("fields") if "fields" in node else node.get("children")
            if not isinstance(raw_fields, list) or not (1 <= len(raw_fields) <= MAX_FORM_FIELDS):
                raise UiSchemaError(f"Form must declare 1..{MAX_FORM_FIELDS} fields")
            validated_fields: list[dict[str, Any]] = []
            for item in raw_fields:
                fn = self.validate_node(item, depth + 1)
                if fn["type"] != "field":
                    raise UiSchemaError("Form items must have type 'field'")
                validated_fields.append(fn)
            variant = str(node.get("variant") or "primary").strip()
            if variant not in ALLOWED_ACTION_VARIANTS:
                raise UiSchemaError(f"Unsupported form variant: {variant!r}")
            cols = node.get("columns", 1)
            if isinstance(cols, bool) or cols not in (1, 2):
                raise UiSchemaError("form.columns must be 1 or 2")
            submit_icon = validate_ui_icon(node.get("submit_icon"), default="") if node.get("submit_icon") else ""
            return {
                "type": "form",
                "id": fid,
                "action_id": action_id,
                "title": _clean_text(node.get("title"), field_name="form.title", max_len=MAX_TITLE_LEN, redactor=self.redactor),
                "flat": bool(node.get("flat", False)),
                "columns": int(cols),
                "footer_hint": _clean_text(node.get("footer_hint"), field_name="form.footer_hint", max_len=240, redactor=self.redactor),
                "submit_label": _clean_text(node.get("submit_label") or "Apply", field_name="form.submit_label", max_len=64, required=True, redactor=self.redactor),
                "submit_icon": submit_icon,
                "submit_disabled": bool(node.get("submit_disabled", False)),
                "variant": variant,
                "dangerous": bool(node.get("dangerous", False) or variant == "danger"),
                "confirm": _clean_confirm(node.get("confirm"), redactor=self.redactor),
                "secondary_actions": self._validate_action_list(node.get("secondary_actions"), field_name="form.secondary_actions", limit=3),
                "fields": validated_fields,
            }
        if ntype == "action":
            return self._validate_action(node)
        if ntype == "progress":
            val = _clean_number(node.get("value"), field_name="progress.value", allow_none=True)
            if val is not None and not (0.0 <= val <= 100.0):
                raise UiSchemaError("progress.value must be 0..100")
            return {
                "type": "progress",
                "label": _clean_text(node.get("label"), field_name="progress.label", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor),
                "value": val,
                "detail": _clean_text(node.get("detail"), field_name="progress.detail", max_len=300, redactor=self.redactor),
            }
        if ntype == "log_view":
            raw_lines = node.get("lines") or []
            if not isinstance(raw_lines, list) or len(raw_lines) > MAX_LOG_LINES:
                raise UiSchemaError(f"log_view lines must be <= {MAX_LOG_LINES}")
            lines = [
                _clean_text(str(line) if line is not None else "", field_name="log_view.line", max_len=600, redactor=self.redactor)
                for line in raw_lines
            ]
            return {
                "type": "log_view",
                "title": _clean_text(node.get("title"), field_name="log_view.title", max_len=MAX_TITLE_LEN, redactor=self.redactor),
                "lines": lines,
                "empty_message": _clean_text(node.get("empty_message"), field_name="log_view.empty_message", max_len=200, redactor=self.redactor),
            }
        if ntype == "empty":
            return {
                "type": "empty",
                "title": _clean_text(node.get("title"), field_name="empty.title", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor),
                "description": _clean_text(node.get("description"), field_name="empty.description", max_len=500, allow_multiline=True, redactor=self.redactor),
                "icon": validate_ui_icon(node.get("icon"), default="extensions"),
            }
        if ntype == "error":
            act = node.get("action")
            return {
                "type": "error",
                "title": _clean_text(node.get("title"), field_name="error.title", max_len=MAX_TITLE_LEN, required=True, redactor=self.redactor),
                "message": _clean_text(node.get("message"), field_name="error.message", max_len=MAX_TEXT_LEN, allow_multiline=True, required=True, redactor=self.redactor),
                "action": self._validate_action(act) if isinstance(act, dict) else None,
            }
        # ntype == "loading"
        return {
            "type": "loading",
            "message": _clean_text(node.get("message") or "Loading...", field_name="loading.message", max_len=240, required=True, redactor=self.redactor),
        }


_NAV_PAGE_RE = re.compile(r"^[a-z0-9][a-z0-9_:-]{0,127}$")


def validate_ui_tree(raw: Any, *, redactor: SecretRedactor | None = None) -> dict[str, Any]:
    """Validate and sanitize a worker-supplied SDK 1.4/1.5 declarative page tree."""
    if not isinstance(raw, dict):
        raise UiSchemaError("ui.render response must be a JSON object")
    _reject_forbidden_keys(raw)
    _enforce_byte_limit(raw, MAX_PAYLOAD_BYTES, "ui.render")
    ver = str(raw.get("ui_schema_version") or "").strip()
    if ver not in SUPPORTED_UI_SCHEMA_VERSIONS:
        raise UiSchemaError(
            f"Unsupported or missing ui_schema_version {ver!r}; expected {sorted(SUPPORTED_UI_SCHEMA_VERSIONS)!r}"
        )
    if str(raw.get("type") or "").strip() != "page":
        raise UiSchemaError("ui.render root node must have type='page'")
    return _TreeValidator(redactor).validate_node(raw, 0)


def validate_action_response(raw: Any, *, redactor: SecretRedactor | None = None) -> dict[str, Any]:
    """Validate and redact a worker-supplied response to ui.action."""
    if not isinstance(raw, dict):
        raise UiSchemaError("ui.action response must be a JSON object")
    _reject_forbidden_keys(raw)
    _enforce_byte_limit(raw, MAX_PAYLOAD_BYTES, "ui.action response")
    nav_tab = str(raw.get("navigate_tab") or "").strip()
    if nav_tab:
        nav_tab = validate_ui_id(nav_tab, field_name="navigate_tab")
    nav_page = str(raw.get("navigate_page") or "").strip()
    if nav_page and not _NAV_PAGE_RE.match(nav_page):
        raise UiSchemaError(f"Invalid navigate_page target: {nav_page!r}")
    copy_text = _clean_text(
        raw.get("copy_text"),
        field_name="action.copy_text",
        max_len=MAX_OUTPUT_TEXT_LEN,
        allow_multiline=True,
        redactor=redactor,
    )
    dialog_out: dict[str, Any] | None = None
    raw_dlg = raw.get("dialog")
    if raw_dlg is not None:
        if not isinstance(raw_dlg, dict):
            raise UiSchemaError("action.dialog must be an object")
        width_raw = raw_dlg.get("width", 560)
        if isinstance(width_raw, bool) or not isinstance(width_raw, int) or not (420 <= width_raw <= 760):
            raise UiSchemaError("dialog.width must be 420..760")
        dlg_icon = validate_ui_icon(raw_dlg.get("icon"), default="") if raw_dlg.get("icon") else ""
        raw_status = raw_dlg.get("status")
        dlg_status: dict[str, str] | None = None
        if isinstance(raw_status, dict):
            st_txt = _clean_text(raw_status.get("text"), field_name="dialog.status.text", max_len=80, redactor=redactor)
            if st_txt:
                dlg_status = {
                    "text": st_txt,
                    "tone": _clean_tone(raw_status.get("tone"), default="neutral"),
                }
        validator = _TreeValidator(redactor)
        dialog_out = {
            "title": _clean_text(raw_dlg.get("title"), field_name="dialog.title", max_len=MAX_TITLE_LEN, required=True, redactor=redactor),
            "subtitle": _clean_text(raw_dlg.get("subtitle"), field_name="dialog.subtitle", max_len=300, redactor=redactor),
            "icon": dlg_icon,
            "width": width_raw,
            "status": dlg_status,
            "children": validator._validate_children(raw_dlg.get("children"), 0),
        }
    return {
        "ok": bool(raw.get("ok", True)),
        "message": _clean_text(raw.get("message"), field_name="action.message", max_len=500, allow_multiline=True, redactor=redactor),
        "tone": _clean_tone(raw.get("tone"), default="ok" if raw.get("ok", True) else "err"),
        "refresh": bool(raw.get("refresh", True)),
        "clear_drafts": bool(raw.get("clear_drafts", False)),
        "navigate_tab": nav_tab,
        "navigate_page": nav_page,
        "copy_text": copy_text,
        "close_dialog": bool(raw.get("close_dialog", False)),
        "dialog": dialog_out,
    }


def validate_dashboard_widget_payload(
    raw: Any,
    *,
    max_metrics: int = 4,
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Validate and sanitize a bounded SDK 1.4/1.5 Home dashboard widget payload."""
    if not isinstance(raw, dict):
        raise UiSchemaError("ui.widget response must be a JSON object")
    _reject_forbidden_keys(raw)
    _enforce_byte_limit(raw, MAX_ACTION_PAYLOAD_BYTES, "ui.widget")
    ver = str(raw.get("ui_schema_version") or "").strip()
    if ver not in SUPPORTED_UI_SCHEMA_VERSIONS:
        raise UiSchemaError(f"Unsupported ui_schema_version in ui.widget: {ver!r}")
    raw_metrics = raw.get("metrics") or []
    if not isinstance(raw_metrics, list) or len(raw_metrics) > max(1, min(max_metrics, 4)):
        raise UiSchemaError("Dashboard widget metrics exceed allowed cap")
    validator = _TreeValidator(redactor)
    metrics: list[dict[str, Any]] = []
    for item in raw_metrics:
        if not isinstance(item, dict):
            raise UiSchemaError("Widget metric must be an object")
        candidate = {"type": "metric", **item}
        metrics.append(validator.validate_node(candidate, 1))
    return {
        "ui_schema_version": ver,
        "title": _clean_text(raw.get("title"), field_name="widget.title", max_len=MAX_TITLE_LEN, required=True, redactor=redactor),
        "status": _clean_text(raw.get("status"), field_name="widget.status", max_len=120, redactor=redactor),
        "tone": _clean_tone(raw.get("tone"), default="neutral"),
        "metrics": metrics,
    }


def validate_page_activity_payload(
    ext_id: str,
    raw: Any,
    *,
    declared_pages: set[str],
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Validate and sanitize an SDK 1.6 bounded page activity indicator notification."""
    if not isinstance(raw, dict):
        raise UiSchemaError("Page activity payload must be a JSON object")
    _reject_forbidden_keys(raw)
    _enforce_byte_limit(raw, MAX_PAGE_ACTIVITY_BYTES, "ui.page_activity")
    pid = validate_ui_id(raw.get("page_id"), field_name="page_activity.page_id")
    if pid not in declared_pages:
        raise UiSchemaError(f"Undeclared page_id {pid!r} for extension {ext_id!r}")
    state = str(raw.get("state") or "none").strip().lower()
    if state not in ALLOWED_PAGE_ACTIVITY_STATES:
        raise UiSchemaError(f"Unsupported page activity state: {state!r}")
    cnt = raw.get("count", 0)
    if isinstance(cnt, bool) or not isinstance(cnt, int) or not (0 <= cnt <= 99):
        raise UiSchemaError("Page activity count must be an integer 0..99")
    return {
        "extension_id": ext_id,
        "page_id": pid,
        "nav_page_id": f"ext:{ext_id}:{pid}",
        "state": state,
        "count": cnt,
        "tooltip": _clean_text(raw.get("tooltip"), field_name="page_activity.tooltip", max_len=100, redactor=redactor),
        "tooltip_ru": _clean_text(raw.get("tooltip_ru"), field_name="page_activity.tooltip_ru", max_len=100, redactor=redactor),
        "tooltip_en": _clean_text(raw.get("tooltip_en"), field_name="page_activity.tooltip_en", max_len=100, redactor=redactor),
    }


def validate_extension_island_event(
    ext_id: str,
    ext_name: str,
    raw: Any,
    *,
    declared_pages: set[str],
    declared_actions: dict[str, Any],
    granted_permissions: set[str],
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Validate, namespace, and redact an SDK 1.6 Dynamic Island event emitted by an extension worker.

    Strictly forbids system/confirmation spoofing, undeclared action/page routing, and oversized payloads.
    """
    if not isinstance(raw, dict):
        raise UiSchemaError("Dynamic Island extension event must be a JSON object")
    _reject_forbidden_keys(raw)
    _enforce_byte_limit(raw, MAX_ISLAND_EVENT_BYTES, "ui.island_event")
    local_id = validate_ui_id(raw.get("event_id"), field_name="island_event.event_id")
    state = str(raw.get("state") or "").strip().lower()
    if state in FORBIDDEN_ISLAND_EXTENSION_STATES:
        raise UiSchemaError(f"Extension {ext_id!r} is forbidden from emitting system/confirmation state {state!r}")
    if state not in ALLOWED_ISLAND_EXTENSION_STATES:
        raise UiSchemaError(f"Unsupported Dynamic Island extension state: {state!r}")
    if "progress_percent" in raw or "percent" in raw:
        raise UiSchemaError("Unverified progress percentages are not accepted in Dynamic Island extension events")

    is_clear = state == "clear"
    title = _clean_text(
        raw.get("title"),
        field_name="island_event.title",
        max_len=100,
        required=not is_clear,
        redactor=redactor,
    )
    title_ru = _clean_text(raw.get("title_ru"), field_name="island_event.title_ru", max_len=100, redactor=redactor)
    title_en = _clean_text(raw.get("title_en"), field_name="island_event.title_en", max_len=100, redactor=redactor)
    detail = _clean_text(raw.get("detail"), field_name="island_event.detail", max_len=180, redactor=redactor)
    detail_ru = _clean_text(raw.get("detail_ru"), field_name="island_event.detail_ru", max_len=180, redactor=redactor)
    detail_en = _clean_text(raw.get("detail_en"), field_name="island_event.detail_en", max_len=180, redactor=redactor)
    result_preview = _clean_text(
        raw.get("result_preview"),
        field_name="island_event.result_preview",
        max_len=320,
        allow_multiline=True,
        redactor=redactor,
    )
    icon = validate_ui_icon(raw.get("icon"), default="puzzle")

    page_id = ""
    nav_page_id = "extensions"
    if raw.get("page_id"):
        page_id = validate_ui_id(raw.get("page_id"), field_name="island_event.page_id")
        if page_id not in declared_pages:
            raise UiSchemaError(f"Island event references undeclared page_id {page_id!r} for {ext_id!r}")
        nav_page_id = f"ext:{ext_id}:{page_id}"
    open_params = validate_action_payload(raw.get("open_params"))
    _enforce_byte_limit(open_params, 2048, "island_event.open_params")

    cancel_action_id = ""
    cancel_page_id = ""
    cancel_payload: dict[str, Any] = {}
    if raw.get("cancel_action_id"):
        cancel_action_id = validate_ui_id(raw.get("cancel_action_id"), field_name="island_event.cancel_action_id")
        act_spec = declared_actions.get(cancel_action_id)
        if act_spec is None or getattr(act_spec, "kind", "") != "cancel_task":
            raise UiSchemaError(
                f"Island cancel_action_id {cancel_action_id!r} must be declared in manifest supported_actions with kind='cancel_task'"
            )
        req_perms = set(getattr(act_spec, "required_permissions", ()) or ())
        if not req_perms.issubset(granted_permissions):
            raise UiSchemaError(f"Extension {ext_id!r} lacks granted permissions for cancel action {cancel_action_id!r}")
        cancel_page_id = str(getattr(act_spec, "page_id", "") or page_id)
        cancel_payload = validate_action_payload(raw.get("cancel_payload"))
        _enforce_byte_limit(cancel_payload, 2048, "island_event.cancel_payload")

    duration_ms: float | None = None
    if raw.get("duration_ms") is not None:
        d_val = _clean_number(raw.get("duration_ms"), field_name="island_event.duration_ms")
        assert d_val is not None
        if d_val < 0.0:
            raise UiSchemaError("island_event.duration_ms must be >= 0")
        duration_ms = round(d_val, 1)

    category = str(raw.get("category") or "extensions").strip().lower()
    if category not in ("extensions", "agents"):
        category = "extensions"

    return {
        "event_id": f"ext:{ext_id}:{local_id}",
        "local_event_id": local_id,
        "source": "extension",
        "category": category,
        "extension_id": ext_id,
        "extension_name": ext_name,
        "state": state,
        "title": title,
        "title_ru": title_ru,
        "title_en": title_en,
        "detail": detail,
        "detail_ru": detail_ru,
        "detail_en": detail_en,
        "result_preview": result_preview,
        "icon": icon,
        "page_id": page_id,
        "nav_page_id": nav_page_id,
        "open_params": open_params,
        "cancellable": bool(cancel_action_id and state in ("running", "background_task", "agent_working")),
        "cancel_action_id": cancel_action_id,
        "cancel_page_id": cancel_page_id,
        "cancel_payload": cancel_payload,
        "duration_ms": duration_ms,
    }


MAX_ISLAND_WIDGET_BYTES = 6144
ALLOWED_ISLAND_WIDGET_AVAILABILITY = frozenset({"ready", "degraded", "unavailable"})


def validate_widget_updated_payload(ext_id: str, raw: Any) -> dict[str, Any]:
    """Validate an event-driven ``ui.widget_updated`` notification from an SDK 1.6 worker."""
    if not isinstance(raw, dict):
        raise UiSchemaError("ui.widget_updated payload must be a JSON object")
    _reject_forbidden_keys(raw)
    _enforce_byte_limit(raw, 1024, "ui.widget_updated")
    wid = validate_ui_id(raw.get("widget_id"), field_name="widget_updated.widget_id")
    return {
        "extension_id": ext_id,
        "widget_id": wid,
        "full_widget_id": f"ext:{ext_id}:{wid}",
        "state": "widget_updated",
    }


def validate_island_widget_payload(
    ext_id: str,
    widget_id: str,
    raw: Any,
    *,
    declared_pages: set[str],
    declared_actions: dict[str, Any],
    granted_permissions: set[str],
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Validate, sanitize, and bound a declarative SDK 1.6 Live Hub / Dynamic Island widget payload."""
    if not isinstance(raw, dict):
        raise UiSchemaError("Island widget payload must be a JSON object")
    _reject_forbidden_keys(raw)
    _enforce_byte_limit(raw, MAX_ISLAND_WIDGET_BYTES, "ui.island_widget")
    if "progress_percent" in raw or "percent" in raw:
        raise UiSchemaError("Unverified progress percentages are not accepted in island widgets")

    ver = str(raw.get("ui_schema_version") or "1.6").strip()
    if ver not in SUPPORTED_UI_SCHEMA_VERSIONS:
        raise UiSchemaError(f"Unsupported ui_schema_version in island widget: {ver!r}")

    availability = str(raw.get("availability") or "ready").strip().lower()
    if availability not in ALLOWED_ISLAND_WIDGET_AVAILABILITY:
        raise UiSchemaError(f"Unsupported island widget availability: {availability!r}")

    title = _clean_text(raw.get("title"), field_name="island_widget.title", max_len=80, required=True, redactor=redactor)
    subtitle = _clean_text(raw.get("subtitle"), field_name="island_widget.subtitle", max_len=140, redactor=redactor)
    avail_reason = _clean_text(
        raw.get("availability_reason"),
        field_name="island_widget.availability_reason",
        max_len=160,
        redactor=redactor,
    )
    status = _clean_text(raw.get("status"), field_name="island_widget.status", max_len=64, redactor=redactor)
    compact_value = _clean_text(
        raw.get("compact_value"),
        field_name="island_widget.compact_value",
        max_len=48,
        redactor=redactor,
    )
    tone = _clean_tone(raw.get("tone"), default="neutral")
    icon = validate_ui_icon(raw.get("icon"), default="extensions")

    raw_metrics = raw.get("metrics") or []
    if not isinstance(raw_metrics, list) or len(raw_metrics) > 3:
        raise UiSchemaError("Island widget metrics must contain 0..3 entries")
    metrics: list[dict[str, Any]] = []
    for m_item in raw_metrics:
        if not isinstance(m_item, dict):
            raise UiSchemaError("Island widget metric must be an object")
        _reject_forbidden_keys(m_item)
        metrics.append({
            "label": _clean_text(m_item.get("label"), field_name="metric.label", max_len=40, required=True, redactor=redactor),
            "value": _clean_text(str(m_item.get("value") if m_item.get("value") is not None else ""), field_name="metric.value", max_len=48, required=True, redactor=redactor),
            "tone": _clean_tone(m_item.get("tone"), default="neutral"),
        })

    raw_items = raw.get("items") or []
    if not isinstance(raw_items, list) or len(raw_items) > 4:
        raise UiSchemaError("Island widget items must contain 0..4 entries")
    items: list[dict[str, Any]] = []
    for idx, r_item in enumerate(raw_items):
        if not isinstance(r_item, dict):
            raise UiSchemaError("Island widget item must be an object")
        _reject_forbidden_keys(r_item)
        iid = validate_ui_id(r_item.get("id") or f"row_{idx}", field_name="island_widget.item.id")
        nav_page_id = ""
        if r_item.get("page_id"):
            pid = validate_ui_id(r_item.get("page_id"), field_name="island_widget.item.page_id")
            if pid not in declared_pages:
                raise UiSchemaError(f"Island widget item references undeclared page_id {pid!r}")
            nav_page_id = f"ext:{ext_id}:{pid}"
        open_params = validate_action_payload(r_item.get("open_params"))
        _enforce_byte_limit(open_params, 1024, "island_widget.item.open_params")
        items.append({
            "id": iid,
            "title": _clean_text(r_item.get("title"), field_name="item.title", max_len=80, required=True, redactor=redactor),
            "subtitle": _clean_text(r_item.get("subtitle"), field_name="item.subtitle", max_len=120, redactor=redactor),
            "status": _clean_text(r_item.get("status"), field_name="item.status", max_len=36, redactor=redactor),
            "tone": _clean_tone(r_item.get("tone"), default="neutral"),
            "nav_page_id": nav_page_id,
            "open_params": open_params,
        })

    raw_actions = raw.get("actions") or []
    if not isinstance(raw_actions, list) or len(raw_actions) > 3:
        raise UiSchemaError("Island widget actions must contain 0..3 entries")
    actions: list[dict[str, Any]] = []
    for a_item in raw_actions:
        if not isinstance(a_item, dict):
            raise UiSchemaError("Island widget action must be an object")
        _reject_forbidden_keys(a_item)
        aid = validate_ui_id(a_item.get("id"), field_name="island_widget.action.id")
        act_spec = declared_actions.get(aid)
        if act_spec is None:
            raise UiSchemaError(
                f"Island widget action {aid!r} must be declared in manifest supported_actions for {ext_id!r}"
            )
        req_perms = set(getattr(act_spec, "required_permissions", ()) or ())
        if not req_perms.issubset(granted_permissions):
            raise UiSchemaError(f"Extension {ext_id!r} lacks granted permissions for widget action {aid!r}")
        a_payload = validate_action_payload(a_item.get("payload"))
        _enforce_byte_limit(a_payload, 1024, "island_widget.action.payload")
        variant = str(a_item.get("variant") or "secondary").strip().lower()
        if variant not in ("primary", "secondary", "ghost", "danger"):
            variant = "secondary"
        actions.append({
            "id": aid,
            "label": _clean_text(a_item.get("label"), field_name="action.label", max_len=36, required=True, redactor=redactor),
            "icon": validate_ui_icon(a_item.get("icon"), default="") if a_item.get("icon") else "",
            "variant": variant,
            "dangerous": bool(getattr(act_spec, "dangerous", False)),
            "payload": a_payload,
        })

    return {
        "ui_schema_version": ver,
        "extension_id": ext_id,
        "widget_id": widget_id,
        "full_widget_id": f"ext:{ext_id}:{widget_id}",
        "title": title,
        "subtitle": subtitle,
        "icon": icon,
        "availability": availability,
        "availability_reason": avail_reason,
        "status": status,
        "compact_value": compact_value,
        "tone": tone,
        "metrics": metrics,
        "items": items,
        "actions": actions,
    }
