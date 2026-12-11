"""Minimal SDK 1.6 demonstration worker: pinnable navigation page, page activity & Dynamic Island events."""
from __future__ import annotations

import time
from typing import Any

from backend.extensions.sdk import ExtensionApp, OwnerUiContext

app = ExtensionApp("sdk16_demo", "1.0.0", api_version="1.6")

_STATE: dict[str, Any] = {
    "running": False,
    "started_at": 0.0,
    "last_outcome": "idle",
    "runs_completed": 0,
    "history": [],
}


@app.tool("demo_ping", description="Health check tool for the SDK 1.6 demo extension.")
def demo_ping(label: str = "ok") -> dict[str, Any]:
    return {
        "extension": app.extension_id,
        "api_version": app.api_version,
        "label": str(label or "ok")[:64],
        "running": bool(_STATE["running"]),
    }


def _sync_live_indicators() -> None:
    running = bool(_STATE["running"])
    app.set_page_activity(
        "overview",
        state="active" if running else "none",
        count=1 if running else 0,
        tooltip_ru="Выполняется демо-задача" if running else "",
        tooltip_en="Demo task running" if running else "",
    )
    app.notify_widget_updated("demo_widget")


@app.island_widget("demo_widget")
def render_demo_island_widget(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    running = bool(_STATE["running"])
    runs = int(_STATE.get("runs_completed") or 0)
    hist: list[dict[str, Any]] = list(_STATE.get("history") or [])[-3:]
    status_txt = ("Running" if is_en else "Выполняется") if running else ("Ready" if is_en else "Ожидание")
    actions: list[dict[str, Any]] = []
    if running:
        actions.append({
            "id": "complete_demo_task",
            "label": "Finish" if is_en else "Завершить",
            "icon": "check",
            "variant": "primary",
        })
        actions.append({
            "id": "cancel_demo_task",
            "label": "Cancel" if is_en else "Отменить",
            "icon": "stop",
            "variant": "ghost",
        })
    else:
        actions.append({
            "id": "start_demo_task",
            "label": "Start" if is_en else "Запустить",
            "icon": "play",
            "variant": "primary",
        })
    return {
        "ui_schema_version": "1.6",
        "title": "SDK 1.6 Demo" if is_en else "Демо SDK 1.6",
        "subtitle": (
            "Declarative island card with typed actions"
            if is_en
            else "Декларативный виджет острова с действиями"
        ),
        "icon": "activity",
        "availability": "ready",
        "status": status_txt,
        "compact_value": ("Demo: active" if is_en else "Демо: активно") if running else f"Demo · {runs}",
        "tone": "accent" if running else "ok",
        "metrics": [
            {
                "label": "Completed" if is_en else "Выполнено",
                "value": str(runs),
                "tone": "ok" if runs > 0 else "neutral",
            },
            {
                "label": "Last" if is_en else "Исход",
                "value": str(_STATE.get("last_outcome") or "idle"),
                "tone": "neutral",
            },
        ],
        "items": [
            {
                "id": f"h_{idx}",
                "title": str(h.get("title") or "Run"),
                "status": str(h.get("status") or "ok"),
                "tone": str(h.get("tone") or "ok"),
                "page_id": "overview",
            }
            for idx, h in enumerate(reversed(hist))
        ],
        "actions": actions,
    }


@app.ui_page("overview")
def render_overview(ui_ctx: OwnerUiContext, _params: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    running = bool(_STATE["running"])
    status_val = (
        ("Running" if is_en else "Выполняется")
        if running
        else ("Idle" if is_en else "Ожидание")
    )
    return {
        "ui_schema_version": "1.6",
        "type": "page",
        "title": "SDK 1.6 Demo" if is_en else "Демо SDK 1.6",
        "subtitle": (
            "Pinnable navigation page, bounded activity indicator, and Dynamic Island integration."
            if is_en
            else "Закрепляемая страница навигации, индикатор активности и интеграция с Dynamic Island."
        ),
        "icon": "activity",
        "header_status": {
            "label": status_val,
            "tone": "accent" if running else "ok",
        },
        "page_activity": {
            "state": "active" if running else "none",
            "count": 1 if running else 0,
            "tooltip": ("Demo task running" if is_en else "Выполняется демо-задача") if running else "",
        },
        "children": [
            {
                "type": "section",
                "title": "Live Activity State" if is_en else "Состояние активности",
                "flat": True,
                "children": [
                    {
                        "type": "status",
                        "label": "Current Task" if is_en else "Текущая задача",
                        "value": status_val,
                        "tone": "accent" if running else "neutral",
                        "detail": f"Completed runs: {_STATE['runs_completed']}"
                        if is_en
                        else f"Завершено запусков: {_STATE['runs_completed']}",
                    },
                    {
                        "type": "action",
                        "id": "start_demo_task",
                        "label": "Start Demo Activity" if is_en else "Запустить демо-активность",
                        "variant": "primary",
                        "icon": "play",
                        "disabled": running,
                    },
                    {
                        "type": "action",
                        "id": "complete_demo_task",
                        "label": "Finish Successfully" if is_en else "Завершить успешно",
                        "variant": "secondary",
                        "icon": "check",
                        "disabled": not running,
                    },
                    {
                        "type": "action",
                        "id": "cancel_demo_task",
                        "label": "Cancel Activity" if is_en else "Отменить активность",
                        "variant": "ghost",
                        "icon": "stop",
                        "disabled": not running,
                    },
                ],
            }
        ],
    }


@app.ui_action("start_demo_task")
def action_start_demo_task(ui_ctx: OwnerUiContext, _payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    _STATE["running"] = True
    _STATE["started_at"] = time.monotonic()
    _STATE["last_outcome"] = "running"
    _sync_live_indicators()
    app.emit_island_event(
        "demo_job",
        "background_task",
        title="SDK 1.6 Demo Task",
        title_ru="Демо-задача SDK 1.6",
        title_en="SDK 1.6 Demo Task",
        detail="Indexing workspace metadata",
        detail_ru="Проверка декларативного потока событий",
        detail_en="Verifying declarative event flow",
        icon="activity",
        page_id="overview",
        cancel_action_id="cancel_demo_task",
    )
    return {
        "ok": True,
        "message": "Demo activity started" if is_en else "Демо-активность запущена",
        "refresh": True,
    }


@app.ui_action("complete_demo_task")
def action_complete_demo_task(ui_ctx: OwnerUiContext, _payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    started = float(_STATE.get("started_at") or time.monotonic())
    dur_ms = max(0.0, (time.monotonic() - started) * 1000.0)
    _STATE["running"] = False
    _STATE["runs_completed"] = int(_STATE.get("runs_completed") or 0) + 1
    _STATE["last_outcome"] = "completed"
    hist = list(_STATE.get("history") or [])
    hist.append({
        "title": f"Run #{_STATE['runs_completed']} ({int(dur_ms)}ms)",
        "status": "OK",
        "tone": "ok",
    })
    _STATE["history"] = hist[-6:]
    _sync_live_indicators()
    app.emit_island_event(
        "demo_job",
        "completed",
        title="SDK 1.6 Demo Task",
        title_ru="Демо-задача SDK 1.6",
        title_en="SDK 1.6 Demo Task",
        detail="Completed cleanly",
        detail_ru="Успешно завершено",
        detail_en="Completed cleanly",
        result_preview="Processed 12 declarative items with 0 errors.",
        icon="check",
        page_id="overview",
        duration_ms=dur_ms,
    )
    return {
        "ok": True,
        "message": "Demo activity completed" if is_en else "Демо-активность завершена",
        "refresh": True,
    }


@app.ui_action("cancel_demo_task")
def action_cancel_demo_task(ui_ctx: OwnerUiContext, _payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    _STATE["running"] = False
    _STATE["last_outcome"] = "cancelled"
    hist = list(_STATE.get("history") or [])
    hist.append({"title": "Cancelled run", "status": "Cancelled", "tone": "warn"})
    _STATE["history"] = hist[-6:]
    _sync_live_indicators()
    app.emit_island_event(
        "demo_job",
        "clear",
        title="Cancelled",
        page_id="overview",
    )
    return {
        "ok": True,
        "message": "Demo activity cancelled" if is_en else "Демо-активность отменена",
        "refresh": True,
    }


@app.on_shutdown()
def _on_shutdown() -> None:
    _STATE["running"] = False


if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
