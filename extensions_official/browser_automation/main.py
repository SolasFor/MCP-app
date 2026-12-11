"""Official Browser Automation extension (SDK 1.5, isolated Edge/Chrome CDP engine)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.extensions.sdk import ExtensionApp, OwnerUiContext

try:
    from .session_manager import IsolatedCdpSessionManager, find_chromium_binary
except ImportError:
    from session_manager import IsolatedCdpSessionManager, find_chromium_binary

app = ExtensionApp("browser_automation", "1.2.0", api_version="1.6")

_MGR: IsolatedCdpSessionManager | None = None


def _sessions() -> IsolatedCdpSessionManager:
    global _MGR
    if _MGR is None or _MGR._data_dir != app.data_dir.resolve():
        if _MGR is not None:
            _MGR.close_all()
        _MGR = IsolatedCdpSessionManager(app.data_dir)
    return _MGR


def _current_scope() -> str:
    ctx = app.caller_context
    if ctx is not None and ctx.scope:
        return ctx.scope
    ui_ctx = app.ui_context
    if ui_ctx is not None and ui_ctx.origin == "owner_local" and ui_ctx.owner_scope:
        return f"ui:{ui_ctx.owner_scope}"
    raise PermissionError("Browser Automation requires a verified caller or owner UI scope")


@app.on_shutdown()
def _shutdown_sessions() -> None:
    if _MGR is not None:
        _MGR.close_all()


def _load_settings() -> dict[str, Any]:
    cfg_path = app.data_dir / "owner-config.json"
    defaults = {"headless_default": True, "navigation_timeout_s": 15, "max_sessions": 2}
    if not cfg_path.is_file():
        return defaults
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            defaults.update(raw)
    except (OSError, ValueError):
        pass
    return defaults


@app.tool("browser_status", description="Report Edge/Chrome binary availability, profiles, and CDP sessions.")
def browser_status() -> dict[str, Any]:
    scope = _current_scope()
    mgr = _sessions()
    binary = find_chromium_binary()
    cfg = _load_settings()
    return {
        "browser_found": bool(binary),
        "browser_path": binary or "",
        "cdp_supported": bool(binary),
        "isolated_profiles": mgr.list_profiles(owner_scope=scope),
        "active_sessions": mgr.list_sessions(owner_scope=scope),
        "headless_default": bool(cfg.get("headless_default", True)),
    }


@app.tool("browser_profiles", description="Detect installed Chromium browsers and list isolated profiles.")
def browser_profiles() -> dict[str, Any]:
    st = browser_status()
    return {
        "browser_found": st["browser_found"],
        "browser_path": st["browser_path"],
        "profiles": st["isolated_profiles"],
    }


@app.tool("browser_session_start", description="Start an isolated Chromium CDP session.")
def browser_session_start(profile: str = "default", headless: bool | None = None) -> dict[str, Any]:
    scope = _current_scope()
    cfg = _load_settings()
    use_headless = bool(cfg.get("headless_default", True)) if headless is None else bool(headless)
    sess = _sessions().start_session(
        owner_scope=scope,
        profile=profile,
        headless=use_headless,
        max_sessions=int(cfg.get("max_sessions", 2)),
        timeout_s=float(cfg.get("navigation_timeout_s", 15)),
    )
    return {
        "started": True,
        "session_id": sess.session_id,
        "profile": sess.profile,
        "profile_dir": str(sess.profile_dir),
        "pid": sess.pid,
        "port": sess.port,
        "headless": sess.headless,
    }


@app.tool("browser_session_close", description="Close an active isolated Chromium CDP session.")
def browser_session_close(session_id: str) -> dict[str, Any]:
    scope = _current_scope()
    closed = _sessions().close_session(session_id, owner_scope=scope)
    return {"closed": closed, "session_id": session_id}


@app.tool("browser_open_url", description="Validate an http(s) URL and navigate inside an isolated CDP session.")
def browser_open_url(
    url: str,
    profile: str = "default",
    session_id: str = "",
    headless: bool | None = None,
) -> dict[str, Any]:
    scope = _current_scope()
    cfg = _load_settings()
    use_headless = bool(cfg.get("headless_default", True)) if headless is None else bool(headless)
    timeout_s = float(cfg.get("navigation_timeout_s", 15))
    try:
        return _sessions().navigate(
            url,
            owner_scope=scope,
            session_id=session_id,
            profile=profile,
            headless=use_headless,
            max_sessions=int(cfg.get("max_sessions", 2)),
            timeout_s=timeout_s,
        )
    except (ValueError, KeyError, PermissionError):
        raise
    except Exception as exc:  # noqa: BLE001
        return {"opened": False, "reason": str(exc)}


@app.tool("browser_extract_text", description="Extract bounded visible text from active isolated page.")
def browser_extract_text(session_id: str = "", max_chars: int = 8000) -> dict[str, Any]:
    return _sessions().extract_text(session_id=session_id, max_chars=max_chars, owner_scope=_current_scope())


@app.tool("browser_extract_links", description="Extract bounded http/https links from active isolated page.")
def browser_extract_links(session_id: str = "", limit: int = 50) -> dict[str, Any]:
    return _sessions().extract_links(session_id=session_id, limit=limit, owner_scope=_current_scope())


@app.tool("browser_dom_summary", description="Summarize DOM elements on active isolated page.")
def browser_dom_summary(session_id: str = "") -> dict[str, Any]:
    return _sessions().dom_summary(session_id=session_id, owner_scope=_current_scope())


@app.tool("browser_screenshot", description="Capture PNG screenshot of active isolated page into extension storage.")
def browser_screenshot(session_id: str = "") -> dict[str, Any]:
    return _sessions().screenshot(session_id=session_id, owner_scope=_current_scope())


@app.tool("browser_click", description="Click element matching CSS selector in active isolated CDP session.")
def browser_click(selector: str, session_id: str = "") -> dict[str, Any]:
    return _sessions().click_selector(selector, session_id=session_id, owner_scope=_current_scope())


@app.tool("browser_fill", description="Fill non-password input matching CSS selector in active isolated CDP session.")
def browser_fill(selector: str, value: str, session_id: str = "") -> dict[str, Any]:
    return _sessions().fill_selector(selector, value, session_id=session_id, owner_scope=_current_scope())


@app.tool("browser_wait_for", description="Wait for CSS selector on active isolated page.")
def browser_wait_for(selector: str, session_id: str = "", timeout_s: float = 8.0) -> dict[str, Any]:
    return _sessions().wait_for_selector(
        selector,
        session_id=session_id,
        timeout_s=timeout_s,
        owner_scope=_current_scope(),
    )


@app.status_provider()
def describe_status(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    st = browser_status()
    found = bool(st["browser_found"])
    sessions = st["active_sessions"]
    mode_txt = (
        ("Headless CDP" if st["headless_default"] else "Visible CDP")
        if is_en
        else ("Headless CDP (без окна)" if st["headless_default"] else "Видимый CDP")
    )
    if not found:
        return {
            "state": "missing_dependency",
            "mode": mode_txt,
            "summary": "Edge or Chrome executable not found on host." if is_en else "Edge или Chrome не найден на компьютере.",
            "dependencies": [
                {"name": "Edge / Chrome (CDP)", "status": "missing", "detail": "Install Edge or Chrome"},
            ],
            "callout": {
                "level": "warn",
                "text": (
                    "Install Microsoft Edge or Google Chrome to start isolated CDP browser sessions."
                    if is_en
                    else "Установите Microsoft Edge или Google Chrome для работы изолированных CDP-сессий."
                ),
            },
        }
    return {
        "state": "ready",
        "mode": mode_txt,
        "summary": (
            f"{Path(st['browser_path']).name} ready · active sessions: {len(sessions)} · isolated profiles only"
            if is_en
            else f"{Path(st['browser_path']).name} готов · активных сессий: {len(sessions)} · только изолированные профили"
        ),
        "dependencies": [
            {"name": Path(st["browser_path"]).name, "status": "ok", "detail": st["browser_path"]},
        ],
    }


@app.ui_page("browser")
def render_browser_page(ui_ctx: OwnerUiContext, _params: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    st = browser_status()
    found = bool(st["browser_found"])
    binary_path = str(st["browser_path"] or "")
    sessions = list(st["active_sessions"])
    profiles = list(st["isolated_profiles"])

    session_rows = [
        {
            "cells": [
                str(s["session_id"]),
                str(s["profile"]),
                str(s["pid"]),
                str(s.get("current_url") or "about:blank"),
                str(s.get("title") or "—"),
            ],
            "tone": "ok",
        }
        for s in sessions
    ]
    profile_rows = [
        {"cells": [name, path]}
        for name, path in _sessions().list_profile_entries(owner_scope=_current_scope())[:50]
    ]

    return {
        "ui_schema_version": "1.4",
        "type": "page",
        "title": "Browser Automation" if is_en else "Браузерная автоматизация",
        "subtitle": (
            "Isolated Edge/Chrome CDP sessions; owner browser profiles and cookies are never accessed."
            if is_en
            else "Изолированные CDP-сессии Edge/Chrome; профили и cookies владельца не затрагиваются."
        ),
        "children": [
            {
                "type": "status",
                "label": "Chromium CDP Engine" if is_en else "Движок Chromium CDP",
                "value": Path(binary_path).name if found else ("Missing dependency" if is_en else "Не найден"),
                "tone": "ok" if found else "warn",
                "detail": (
                    f"{binary_path} · sessions={len(sessions)}"
                    if found
                    else ("Install Edge or Chrome to enable CDP automation." if is_en else "Установите Edge или Chrome для CDP.")
                ),
            },
            {
                "type": "tabs",
                "active_tab_id": "sessions",
                "children": [
                    {
                        "id": "sessions",
                        "type": "tab",
                        "title": "Sessions & Open URL" if is_en else "Сессии и URL",
                        "badge": str(len(sessions)),
                        "children": [
                            {
                                "type": "form",
                                "id": "open_url_form",
                                "action_id": "open_url",
                                "title": "Navigate in Isolated CDP Session" if is_en else "Открыть адрес в изолированной CDP-сессии",
                                "submit_label": "Open URL" if is_en else "Открыть URL",
                                "variant": "primary",
                                "fields": [
                                    {
                                        "type": "field",
                                        "id": "target_url",
                                        "field_type": "text",
                                        "label": "Target URL (http/https)" if is_en else "Целевой адрес (http/https)",
                                        "placeholder": "https://example.com",
                                        "required": True,
                                    },
                                    {
                                        "type": "field",
                                        "id": "profile",
                                        "field_type": "text",
                                        "label": "Isolated Profile" if is_en else "Изолированный профиль",
                                        "value": "default",
                                    },
                                ],
                            },
                            {
                                "type": "table",
                                "columns": [
                                    "Session" if is_en else "Сессия",
                                    "Profile" if is_en else "Профиль",
                                    "PID",
                                    "URL",
                                    "Title" if is_en else "Заголовок",
                                ],
                                "rows": session_rows,
                                "empty_message": "No active CDP sessions." if is_en else "Нет активных CDP-сессий.",
                                "max_height": 220,
                            },
                        ],
                    },
                    {
                        "id": "profiles",
                        "type": "tab",
                        "title": "Isolated Profiles" if is_en else "Профили",
                        "badge": str(len(profiles)),
                        "children": [
                            {
                                "type": "table",
                                "columns": ["Profile" if is_en else "Профиль", "Directory" if is_en else "Каталог"],
                                "rows": profile_rows,
                                "empty_message": "No isolated profiles created yet." if is_en else "Профили ещё не созданы.",
                                "max_height": 260,
                            }
                        ],
                    },
                    {
                        "id": "diagnostics",
                        "type": "tab",
                        "title": "Security & Diagnostics" if is_en else "Безопасность",
                        "children": [
                            {
                                "type": "notice",
                                "tone": "neutral",
                                "title": "Isolation & URL Policy" if is_en else "Политика изоляции и URL",
                                "message": (
                                    "Only http:// and https:// URLs are allowed (file:/javascript:/data:/chrome: blocked). Launches use isolated `--user-data-dir` inside extension storage with `browser_interact` disabled by default."
                                    if is_en
                                    else "Разрешены только http:// и https:// (file:/javascript:/data:/chrome: заблокированы). Запуск использует изолированный `--user-data-dir` в хранилище расширения; `browser_interact` выключен по умолчанию."
                                ),
                            }
                        ],
                    },
                ],
            },
        ],
    }


@app.ui_action("open_url")
def action_open_url(ui_ctx: OwnerUiContext, payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    raw_target = str(payload.get("target_url") or "").strip()
    prof = str(payload.get("profile") or "default").strip() or "default"
    try:
        res = browser_open_url(url=raw_target, profile=prof)
    except ValueError as exc:
        return {"ok": False, "tone": "err", "message": str(exc), "refresh": False}
    if not res.get("opened"):
        return {
            "ok": False,
            "tone": "err",
            "message": str(res.get("reason") or ("CDP launch failed" if is_en else "Ошибка запуска CDP")),
            "refresh": True,
        }
    return {
        "ok": True,
        "tone": "ok",
        "message": (
            f"Loaded {res.get('url')} in session {res.get('session_id')} ({res.get('title') or 'no title'})."
            if is_en
            else f"Открыто {res.get('url')} в сессии {res.get('session_id')} ({res.get('title') or 'без заголовка'})."
        ),
        "refresh": True,
    }


@app.island_widget("browser_tasks")
def render_browser_island_widget(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    bin_path = find_chromium_binary()
    if not bin_path:
        msg = "Chromium/Edge not detected" if is_en else "Chromium/Edge не найден"
        return {
            "ui_schema_version": "1.6",
            "title": "Browser CDP",
            "subtitle": msg,
            "icon": "connections",
            "availability": "unavailable",
            "availability_reason": msg,
            "status": "Unavailable" if is_en else "Недоступно",
            "compact_value": "CDP: off",
            "tone": "neutral",
            "metrics": [],
            "items": [],
            "actions": [
                {
                    "id": "open_browser_page",
                    "label": "Open" if is_en else "Открыть",
                    "icon": "connections",
                    "variant": "ghost",
                }
            ],
        }
    scope = f"ui:{ui_ctx.owner_scope}" if ui_ctx.owner_scope else "ui:owner"
    active_list = _sessions().list_sessions(scope)
    cnt = len(active_list)
    rows = [
        {
            "id": f"b_{idx}",
            "title": str(s.get("title") or s.get("url") or s.get("session_id") or "Session")[:48],
            "status": "Active" if is_en else "Активна",
            "tone": "accent",
            "page_id": "browser",
        }
        for idx, s in enumerate(active_list[:3])
    ]
    return {
        "ui_schema_version": "1.6",
        "title": "Browser CDP",
        "subtitle": f"Isolated sessions: {cnt}" if is_en else f"Изолированных сессий: {cnt}",
        "icon": "connections",
        "availability": "ready",
        "status": (f"{cnt} active" if is_en else f"Активно: {cnt}") if cnt else ("Idle" if is_en else "Нет сессий"),
        "compact_value": f"CDP · {cnt}",
        "tone": "accent" if cnt > 0 else "ok",
        "metrics": [
            {"label": "Sessions" if is_en else "Сессий", "value": str(cnt), "tone": "accent" if cnt else "neutral"}
        ],
        "items": rows,
        "actions": [
            {
                "id": "open_browser_page",
                "label": "Open" if is_en else "Открыть",
                "icon": "connections",
                "variant": "secondary",
            }
        ],
    }


if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
