"""Official read-only GitHub Actions & Pull Requests extension (SDK 1.6, ETag-cached, LH-07)."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from backend.extensions.sdk import ExtensionApp, OwnerUiContext
from backend.github_monitor import GitHubActionsMonitor, GitHubRepoSnapshot, parse_repo_list
from backend.provider_telemetry import format_freshness

app = ExtensionApp("github_actions", "1.0.0", api_version="1.6")
_MONITOR = GitHubActionsMonitor(min_interval_s=60.0)


def _cfg_path() -> Path:
    return app.data_dir / "owner-config.json"


def _configured_repos() -> list[str]:
    path = _cfg_path()
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        repos_str = ((raw.get("github") or {}) if isinstance(raw, dict) else {}).get("repositories") or ""
        return parse_repo_list(repos_str)
    except (OSError, ValueError):
        return []


def _save_configured_repos(repos_text: str) -> list[str]:
    repos = parse_repo_list(repos_text)
    path = _cfg_path()
    existing: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}
    gh_sec = dict(existing.get("github") or {}) if isinstance(existing.get("github"), dict) else {}
    gh_sec["repositories"] = ", ".join(repos)
    existing["github"] = gh_sec
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
    return repos


def _collect_snapshots(*, force: bool = False) -> list[GitHubRepoSnapshot]:
    repos = _configured_repos()
    tok = app.secret("github_pat", "")
    return [_MONITOR.fetch_repo_snapshot(r, token=tok, force=force) for r in repos]


@app.tool("github_ci_status")
def github_ci_status(repo: str = "") -> dict[str, Any]:
    tok = app.secret("github_pat", "")
    if repo.strip():
        snap = _MONITOR.fetch_repo_snapshot(repo.strip(), token=tok, force=False)
        return snap.to_dict()
    repos = _configured_repos()
    if not repos:
        return {
            "availability": "unavailable",
            "reason": "No GitHub repositories configured in owner settings",
            "source": "GitHub REST API v3",
            "repositories": [],
        }
    snaps = [_MONITOR.fetch_repo_snapshot(r, token=tok, force=False).to_dict() for r in repos]
    return {
        "availability": "ready" if any(s["availability"] == "ready" for s in snaps) else "unavailable",
        "source": "GitHub REST API v3",
        "repositories": snaps,
    }


@app.status_provider()
def describe_status(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    repos = _configured_repos()
    has_pat = bool(app.secret("github_pat", "").strip())
    if not repos:
        return {
            "readiness": "degraded",
            "summary": (
                "Configure at least one owner/repo to monitor GitHub Actions (read-only)."
                if is_en
                else "Укажите хотя бы один репозиторий owner/repo для мониторинга GitHub Actions (только чтение)."
            ),
            "dependencies": [
                {
                    "name": "GitHub PAT (SecretStore)",
                    "status": "ok" if has_pat else "optional",
                    "detail": ("Configured in DPAPI SecretStore" if has_pat else "Optional for public repos; required for private repos")
                    if is_en
                    else ("Настроен в DPAPI SecretStore" if has_pat else "Опционален для публичных репозиториев; нужен для приватных"),
                }
            ],
        }
    return {
        "readiness": "ready",
        "summary": (
            f"Watching {len(repos)} repo(s) read-only via ETag cache"
            if is_en
            else f"Отслеживается репозиториев (read-only, ETag): {len(repos)}"
        ),
        "dependencies": [
            {
                "name": "GitHub REST API v3",
                "status": "ok",
                "detail": ", ".join(repos),
            }
        ],
    }


def _run_tone(conclusion: str, status: str) -> str:
    c = (conclusion or "").lower()
    s = (status or "").lower()
    if s in ("in_progress", "queued", "waiting"):
        return "accent"
    if c == "success":
        return "ok"
    if c in ("failure", "timed_out", "action_required"):
        return "err"
    if c in ("cancelled", "skipped"):
        return "warn"
    return "neutral"


@app.ui_page("workflows")
def render_workflows_page(ui_ctx: OwnerUiContext, _params: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    repos = _configured_repos()
    children: list[dict[str, Any]] = [
        {
            "type": "form",
            "id": "repo_cfg_form",
            "action_id": "save_repos",
            "title": "Watched Repositories" if is_en else "Отслеживаемые репозитории",
            "submit_label": "Save Repositories" if is_en else "Сохранить репозитории",
            "fields": [
                {
                    "type": "field",
                    "id": "repositories",
                    "field_type": "text",
                    "label": "Repositories (owner/repo)" if is_en else "Репозитории (owner/repo, через запятую)",
                    "value": ", ".join(repos),
                    "placeholder": "SolasFor/MCP-app",
                }
            ],
        }
    ]
    if not repos:
        children.append({
            "type": "empty",
            "icon": "activity",
            "title": "No Repositories Configured" if is_en else "Репозитории не настроены",
            "description": (
                "Enter one or more owner/repo slugs above. Optional fine-grained read-only PAT can be stored in Extensions -> Local Secrets (`github_pat`)."
                if is_en
                else "Укажите owner/repo выше. При необходимости токен только для чтения (`github_pat`) сохраняется в «Расширения -> Секреты»."
            ),
        })
        return {
            "ui_schema_version": "1.6",
            "type": "page",
            "title": "GitHub Actions",
            "subtitle": "Read-only CI & Pull Request monitor" if is_en else "Мониторинг сборок CI и PR (только чтение)",
            "icon": "activity",
            "header_status": {"label": "Unavailable" if is_en else "Не настроено", "tone": "neutral"},
            "children": children,
        }

    snaps = _collect_snapshots(force=False)
    any_ready = any(s.availability == "ready" for s in snaps)
    for snap in snaps:
        fresh = format_freshness(snap.fetched_at, lang=ui_ctx.locale)
        etag_note = " (ETag)" if snap.cached_etag else ""
        if snap.availability != "ready":
            children.append({
                "type": "notice",
                "tone": "warn",
                "title": f"{snap.repo} — {'Unavailable' if is_en else 'Недоступно'}",
                "message": f"{snap.reason} · Source: {snap.source}",
            })
            continue
        items = [
            {
                "id": f"run_{r['id'] or idx}",
                "title": f"{r['name']} ({r['branch'] or 'HEAD'})",
                "subtitle": f"#{r['sha']} · {r['event']} · Source: {snap.source} · {fresh}{etag_note}",
                "status": str(r["conclusion"] or r["status"] or "unknown").upper(),
                "tone": _run_tone(r["conclusion"], r["status"]),
                "icon": "activity",
            }
            for idx, r in enumerate(snap.runs)
        ]
        for pr in snap.pull_requests[:3]:
            items.append({
                "id": f"pr_{pr['number']}",
                "title": f"PR #{pr['number']}: {pr['title']}",
                "subtitle": f"branch: {pr['branch']}",
                "status": "DRAFT" if pr["draft"] else "OPEN",
                "tone": "neutral" if pr["draft"] else "accent",
                "icon": "connections",
            })
        safe_slug = re.sub(r"[^a-z0-9_-]", "_", snap.repo.lower())[:32]
        children.append({
            "type": "list",
            "id": f"list_{safe_slug}",
            "title": f"{snap.repo} · {snap.source} · {fresh}",
            "items": items,
            "empty_title": "No workflow runs found" if is_en else "Запуски workflow не найдены",
        })

    return {
        "ui_schema_version": "1.6",
        "type": "page",
        "title": "GitHub Actions",
        "subtitle": "Read-only GitHub REST API v3 with ETag caching" if is_en else "GitHub REST API v3 (только чтение, кэш ETag)",
        "icon": "activity",
        "header_status": {
            "label": ("Connected" if is_en else "Подключено") if any_ready else ("Unavailable" if is_en else "Недоступно"),
            "tone": "ok" if any_ready else "warn",
        },
        "header_actions": [
            {
                "id": "refresh_ci",
                "label": "Refresh" if is_en else "Обновить",
                "icon": "refresh",
                "variant": "secondary",
            }
        ],
        "children": children,
    }


@app.ui_action("save_repos")
def action_save_repos(ui_ctx: OwnerUiContext, payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    try:
        repos = _save_configured_repos(str(payload.get("repositories") or ""))
    except ValueError as exc:
        return {"ok": False, "tone": "err", "message": str(exc), "refresh": False}
    _MONITOR.clear_cache()
    app.notify_widget_updated("ci_summary")
    return {
        "ok": True,
        "tone": "ok",
        "message": (f"Saved {len(repos)} repository(s)" if is_en else f"Сохранено репозиториев: {len(repos)}"),
        "refresh": True,
    }


@app.ui_action("refresh_ci")
def action_refresh_ci(ui_ctx: OwnerUiContext, _payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    snaps = _collect_snapshots(force=False)
    app.notify_widget_updated("ci_summary")
    ok_cnt = sum(1 for s in snaps if s.availability == "ready")
    return {
        "ok": True,
        "tone": "ok" if ok_cnt else "warn",
        "message": (
            f"Updated GitHub CI status ({ok_cnt}/{len(snaps)} reachable)"
            if is_en
            else f"Статус GitHub CI обновлён (доступно {ok_cnt} из {len(snaps)})"
        ),
        "refresh": True,
    }


@app.island_widget("ci_summary")
def render_ci_island_widget(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    repos = _configured_repos()
    if not repos:
        msg = "No repo configured" if is_en else "Репозиторий не задан"
        return {
            "ui_schema_version": "1.6",
            "title": "GitHub Actions",
            "subtitle": msg,
            "icon": "activity",
            "availability": "unavailable",
            "availability_reason": msg,
            "status": "Unavailable" if is_en else "Недоступно",
            "compact_value": "CI: off",
            "tone": "neutral",
            "metrics": [],
            "items": [],
            "actions": [
                {
                    "id": "open_gh_page",
                    "label": "Configure" if is_en else "Настроить",
                    "icon": "settings",
                    "variant": "secondary",
                }
            ],
        }
    snap = _MONITOR.fetch_repo_snapshot(repos[0], token=app.secret("github_pat", ""), force=False)
    if snap.availability != "ready":
        return {
            "ui_schema_version": "1.6",
            "title": f"CI · {snap.repo}",
            "subtitle": snap.reason,
            "icon": "activity",
            "availability": "unavailable",
            "availability_reason": snap.reason,
            "status": "Unavailable" if is_en else "Недоступно",
            "compact_value": "CI: unavail",
            "tone": "warn",
            "metrics": [],
            "items": [],
            "actions": [
                {
                    "id": "refresh_ci",
                    "label": "Retry" if is_en else "Повторить",
                    "icon": "refresh",
                    "variant": "secondary",
                }
            ],
        }
    latest = snap.runs[0] if snap.runs else None
    tone = _run_tone(latest["conclusion"], latest["status"]) if latest else "neutral"
    st_lbl = str((latest["conclusion"] or latest["status"]) if latest else "idle").upper()
    fresh = format_freshness(snap.fetched_at, lang=ui_ctx.locale)
    return {
        "ui_schema_version": "1.6",
        "title": f"CI · {snap.repo}",
        "subtitle": f"{snap.source} · {fresh}",
        "icon": "activity",
        "availability": "ready",
        "status": st_lbl,
        "compact_value": f"CI · {st_lbl}",
        "tone": tone,
        "metrics": [
            {"label": "Runs", "value": str(len(snap.runs)), "tone": tone},
            {"label": "Open PRs" if is_en else "Открыто PR", "value": str(len(snap.pull_requests)), "tone": "neutral"},
        ],
        "items": [
            {
                "id": f"r_{idx}",
                "title": str(r["name"])[:44],
                "status": str(r["conclusion"] or r["status"]).upper()[:16],
                "tone": _run_tone(r["conclusion"], r["status"]),
                "page_id": "workflows",
            }
            for idx, r in enumerate(snap.runs[:2])
        ],
        "actions": [
            {
                "id": "refresh_ci",
                "label": "Refresh" if is_en else "Обновить",
                "icon": "refresh",
                "variant": "secondary",
            },
            {
                "id": "open_gh_page",
                "label": "Open" if is_en else "Открыть",
                "icon": "activity",
                "variant": "ghost",
            },
        ],
    }


if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
