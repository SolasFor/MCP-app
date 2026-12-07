"""Minimal starter extension template built with MCP-app Extension SDK v1.4."""
from __future__ import annotations

import json
from typing import Any

from backend.extensions.sdk import ExtensionApp, OwnerUiContext

app = ExtensionApp("starter_template", "1.1.0", api_version="1.4")


def _load_config() -> dict[str, Any]:
    cfg_path = app.data_dir / "starter-config.json"
    if not cfg_path.is_file():
        return {"greeting": "Hello from SDK 1.4", "notes": []}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"greeting": "Hello from SDK 1.4", "notes": []}
    except (OSError, ValueError):
        return {"greeting": "Hello from SDK 1.4", "notes": []}


@app.tool("ping", description="Echo a note and confirm data directory persistence.")
def ping(note: str = "pong") -> dict[str, Any]:
    return {"extension": app.extension_id, "version": app.version, "note": note, "data_dir": str(app.data_dir)}


@app.ui_provider()
def describe_ui() -> dict[str, Any]:
    return {"status": "ready"}


@app.ui_page("overview")
def render_overview(ui_ctx: OwnerUiContext, _params: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    cfg = _load_config()
    notes = list(cfg.get("notes") or [])[-10:]
    return {
        "ui_schema_version": "1.4",
        "type": "page",
        "title": "Starter Overview" if is_en else "Стартовый шаблон",
        "subtitle": str(cfg.get("greeting") or "Hello from SDK 1.4"),
        "children": [
            {
                "type": "status",
                "label": "Extension Status" if is_en else "Статус расширения",
                "value": f"v{app.version} (SDK {app.api_version})",
                "tone": "ok",
                "detail": str(app.data_dir),
            },
            {
                "type": "form",
                "id": "note_form",
                "action_id": "save_note",
                "title": "Save Persistent Owner Note" if is_en else "Сохранить заметку владельца",
                "submit_label": "Save Note" if is_en else "Сохранить заметку",
                "variant": "primary",
                "fields": [
                    {
                        "type": "field",
                        "id": "note_text",
                        "field_type": "text",
                        "label": "Note" if is_en else "Заметка",
                        "required": True,
                        "max_length": 200,
                    }
                ],
            },
            {
                "type": "log_view",
                "title": "Saved Notes" if is_en else "Сохранённые заметки",
                "lines": [str(n) for n in notes],
                "empty_message": "No notes saved yet." if is_en else "Заметок пока нет.",
            },
        ],
    }


@app.ui_action("save_note")
def save_note(ui_ctx: OwnerUiContext, payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    text = str(payload.get("note_text") or "").strip()
    if not text:
        return {"ok": False, "tone": "err", "message": "Empty note" if is_en else "Пустая заметка", "refresh": False}
    cfg = _load_config()
    notes = [str(x) for x in (cfg.get("notes") or [])][-19:]
    notes.append(text[:200])
    cfg["notes"] = notes
    cfg_path = app.data_dir / "starter-config.json"
    cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "ok": True,
        "tone": "ok",
        "message": "Note saved" if is_en else "Заметка сохранена",
        "refresh": True,
    }


if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
