"""Official Docker Manager extension (SDK 1.5 with 4-tier permissions and honest availability)."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from backend.extensions.sdk import ExtensionApp, OwnerUiContext

app = ExtensionApp("docker_manager", "1.2.0", api_version="1.6")

_SAFE_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,127}$")
_FULL_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_OUTPUT_CHARS = 32768
_MAX_DOCKER_TIMEOUT_S = 12.0
_DELETE_APPROVAL_TTL_S = 180.0
_APPROVAL_LOCK = threading.Lock()


def _validate_target(value: str, label: str = "target") -> str:
    clean = (value or "").strip()
    if not clean or clean.startswith("-") or not _SAFE_REF_RE.fullmatch(clean):
        raise ValueError(f"Invalid Docker {label}: {value!r}")
    return clean


def _approvals_path() -> Path:
    return app.data_dir / "owner-delete-approvals.json"


@contextmanager
def _approval_file_lock(timeout: float = 5.0):
    lock_path = app.data_dir / ".owner-delete-approvals.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _APPROVAL_LOCK:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        locked = False
        try:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            deadline = time.monotonic() + max(0.1, float(timeout))
            while True:
                try:
                    if sys.platform == "win32":
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Timed out waiting for Docker delete approval lock") from exc
                    time.sleep(0.015)
            yield
        finally:
            if locked:
                try:
                    if sys.platform == "win32":
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)


def _resolve_full_container_id(target: str) -> tuple[str, str]:
    clean = _validate_target(target, "container")
    ok, out, _cli_found, _timed_out = _docker_run_ex(
        ["inspect", "--type", "container", "--format", "{{.Id}}|{{.Name}}", clean],
        timeout=5.0,
    )
    if not ok:
        raise RuntimeError(f"Cannot verify Docker container identity for {clean!r}: {out.strip()}")
    first_line = next((ln.strip() for ln in (out or "").splitlines() if ln.strip()), "")
    raw_id, _, raw_name = first_line.partition("|")
    full_id = raw_id.strip().lower()
    resolved_name = raw_name.strip().lstrip("/")
    if not _FULL_CONTAINER_ID_RE.fullmatch(full_id):
        raise ValueError(f"Docker inspect returned non-canonical container ID for {clean!r}: {raw_id!r}")
    if _FULL_CONTAINER_ID_RE.fullmatch(clean.lower()) and clean.lower() != full_id:
        raise PermissionError("Container identity mismatch")
    return full_id, resolved_name


def _load_approvals_unlocked(now: float) -> list[dict[str, Any]]:
    path = _approvals_path()
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(raw, dict) or raw.get("version") != 2:
        return []
    items = raw.get("approvals")
    if not isinstance(items, list):
        return []
    valid: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("container_id") or "").strip().lower()
        try:
            exp = float(item.get("expires_at") or 0.0)
        except (TypeError, ValueError):
            continue
        if _FULL_CONTAINER_ID_RE.fullmatch(cid) and exp > now:
            valid.append({
                "approval_id": str(item.get("approval_id") or ""),
                "container_id": cid,
                "container_name_at_grant": str(item.get("container_name_at_grant") or "").strip(),
                "allow_force": bool(item.get("allow_force", False)),
                "issued_at": float(item.get("issued_at") or now),
                "expires_at": exp,
            })
    return valid


def _save_approvals_unlocked(approvals: list[dict[str, Any]]) -> None:
    path = _approvals_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    tmp.write_text(
        json.dumps({"version": 2, "approvals": approvals}, indent=2),
        encoding="utf-8",
    )
    os.replace(tmp, path)


def grant_owner_delete_approval(container: str, *, allow_force: bool = False) -> dict[str, Any]:
    full_id, resolved_name = _resolve_full_container_id(container)
    now = time.time()
    entry = {
        "approval_id": secrets.token_hex(16),
        "container_id": full_id,
        "container_name_at_grant": resolved_name,
        "allow_force": bool(allow_force),
        "issued_at": now,
        "expires_at": now + _DELETE_APPROVAL_TTL_S,
    }
    with _approval_file_lock():
        approvals = [
            item
            for item in _load_approvals_unlocked(now)
            if item["container_id"] != full_id
        ]
        approvals.append(entry)
        _save_approvals_unlocked(approvals)
    return entry


def consume_owner_delete_approval(container_id: str, *, force: bool = False) -> bool:
    cid = (container_id or "").strip().lower()
    if not _FULL_CONTAINER_ID_RE.fullmatch(cid):
        raise ValueError(f"Expected immutable 64-hex container ID, got: {container_id!r}")
    now = time.time()
    with _approval_file_lock():
        approvals = _load_approvals_unlocked(now)
        match_idx = -1
        for idx, item in enumerate(approvals):
            if not secrets.compare_digest(str(item["container_id"]), cid):
                continue
            if force and not bool(item.get("allow_force", False)):
                continue
            match_idx = idx
            break
        if match_idx < 0:
            _save_approvals_unlocked(approvals)
            return False
        approvals.pop(match_idx)
        _save_approvals_unlocked(approvals)
        return True


def _docker_run_ex(args: list[str], *, timeout: float = 10.0) -> tuple[bool, str, bool, bool]:
    docker_exe = shutil.which("docker")
    if not docker_exe:
        return False, "docker CLI not found in PATH", False, False
    eff_timeout = max(0.2, min(float(timeout), _MAX_DOCKER_TIMEOUT_S))
    kw: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if sys.platform == "win32":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.Popen([docker_exe, *args], **kw)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc), True, False
    try:
        stdout, stderr = proc.communicate(timeout=eff_timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=1.0)
        except Exception:  # noqa: BLE001
            pass
        sub = args[0] if args else "command"
        return False, f"docker {sub} timed out after {eff_timeout:.1f}s", True, True
    if proc.returncode != 0:
        err = (stderr or stdout or "").strip() or f"docker exited with {proc.returncode}"
        return False, err[:_MAX_OUTPUT_CHARS], True, False
    return True, (stdout or "")[:_MAX_OUTPUT_CHARS], True, False


def _docker_run(args: list[str], *, timeout: float = 10.0) -> tuple[bool, str, bool]:
    ok, out, found, _timed_out = _docker_run_ex(args, timeout=timeout)
    return ok, out, found


def _parse_json_lines(raw: str, limit: int = 100) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in (raw or "").splitlines():
        s = line.strip()
        if s.startswith("{"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    rows.append(obj)
            except ValueError:
                continue
        if len(rows) >= limit:
            break
    return rows


@app.tool("docker_status", description="Check whether local Docker CLI and daemon are available.")
def docker_status() -> dict[str, Any]:
    ok_cli, out_cli, cli_found = _docker_run(["version", "--format", "{{json .Client}}"])
    if not cli_found:
        return {"available": False, "cli_found": False, "daemon_reachable": False, "detail": out_cli}
    ok_daemon, out_srv, _ = _docker_run(["info", "--format", "{{json .ServerVersion}}"])
    client_obj: Any = out_cli.strip()
    if ok_cli and out_cli.strip().startswith("{"):
        try:
            client_obj = json.loads(out_cli)
        except ValueError:
            pass
    return {
        "available": bool(ok_cli and ok_daemon),
        "cli_found": True,
        "daemon_reachable": bool(ok_daemon),
        "client": client_obj if ok_cli else None,
        "server_version": out_srv.strip().strip('"') if ok_daemon else "",
        "detail": "" if ok_daemon else out_srv,
    }


@app.tool("docker_containers", description="List local Docker containers.")
def docker_containers(all_containers: bool = True) -> dict[str, Any]:
    args = ["ps", "--format", "{{json .}}"]
    if all_containers:
        args.insert(1, "-a")
    ok, out, _ = _docker_run(args)
    if not ok:
        return {"available": False, "detail": out, "containers": []}
    return {"available": True, "containers": _parse_json_lines(out, 100)}


@app.tool("docker_images", description="List local Docker images.")
def docker_images() -> dict[str, Any]:
    ok, out, _ = _docker_run(["images", "--format", "{{json .}}"])
    if not ok:
        return {"available": False, "detail": out, "images": []}
    return {"available": True, "images": _parse_json_lines(out, 100)}


@app.tool("docker_networks", description="List local Docker networks.")
def docker_networks() -> dict[str, Any]:
    ok, out, _ = _docker_run(["network", "ls", "--format", "{{json .}}"])
    if not ok:
        return {"available": False, "detail": out, "networks": []}
    return {"available": True, "networks": _parse_json_lines(out, 100)}


@app.tool("docker_volumes", description="List local Docker volumes.")
def docker_volumes() -> dict[str, Any]:
    ok, out, _ = _docker_run(["volume", "ls", "--format", "{{json .}}"])
    if not ok:
        return {"available": False, "detail": out, "volumes": []}
    return {"available": True, "volumes": _parse_json_lines(out, 100)}


@app.tool("docker_inspect", description="Inspect metadata of a validated Docker target.")
def docker_inspect(target: str) -> dict[str, Any]:
    clean = _validate_target(target, "target")
    ok, out, _ = _docker_run(["inspect", clean])
    if not ok:
        return {"ok": False, "target": clean, "detail": out}
    try:
        parsed = json.loads(out)
    except ValueError:
        parsed = out
    return {"ok": True, "target": clean, "inspect": parsed}


@app.tool("docker_logs", description="Fetch bounded tail logs from a container.")
def docker_logs(container: str, tail: int = 80) -> dict[str, Any]:
    clean = _validate_target(container, "container")
    cap = max(1, min(int(tail), 200))
    ok, out, _ = _docker_run(["logs", "--tail", str(cap), clean])
    if not ok:
        return {"ok": False, "container": clean, "detail": out, "logs": ""}
    return {"ok": True, "container": clean, "tail": cap, "logs": out}


@app.tool("docker_stats", description="Read one-shot container resource stats.")
def docker_stats() -> dict[str, Any]:
    ok, out, _ = _docker_run(["stats", "--no-stream", "--format", "{{json .}}"])
    if not ok:
        return {"available": False, "detail": out, "stats": []}
    return {"available": True, "stats": _parse_json_lines(out, 100)}


@app.tool("docker_start", description="Start an existing Docker container.")
def docker_start(container: str) -> dict[str, Any]:
    clean = _validate_target(container, "container")
    ok, out, _, timed_out = _docker_run_ex(["start", clean], timeout=10.0)
    return {"ok": ok, "timed_out": timed_out, "action": "start", "container": clean, "detail": out.strip()}


@app.tool("docker_stop", description="Stop a running Docker container.")
def docker_stop(container: str) -> dict[str, Any]:
    clean = _validate_target(container, "container")
    ok, out, _, timed_out = _docker_run_ex(["stop", clean], timeout=10.0)
    return {"ok": ok, "timed_out": timed_out, "action": "stop", "container": clean, "detail": out.strip()}


@app.tool("docker_restart", description="Restart a Docker container.")
def docker_restart(container: str) -> dict[str, Any]:
    clean = _validate_target(container, "container")
    ok, out, _, timed_out = _docker_run_ex(["restart", clean], timeout=10.0)
    return {"ok": ok, "timed_out": timed_out, "action": "restart", "container": clean, "detail": out.strip()}


@app.tool("docker_pull", description="Pull a validated Docker image reference.")
def docker_pull(image: str) -> dict[str, Any]:
    clean = _validate_target(image, "image")
    ok, out, _, timed_out = _docker_run_ex(["pull", clean], timeout=12.0)
    return {
        "ok": ok,
        "pulled": ok,
        "timed_out": timed_out,
        "action": "pull",
        "image": clean,
        "detail": out.strip(),
    }


@app.tool("docker_remove_container", description="Remove a Docker container (requires confirmed=True and a one-time owner approval bound to full container ID).")
def docker_remove_container(
    container: str,
    force: bool = False,
    confirmed: bool = False,
) -> dict[str, Any]:
    clean = _validate_target(container, "container")
    if not confirmed:
        raise PermissionError(
            "docker_remove_container requires explicit confirmation (`confirmed=True`) and an owner-local delete approval"
        )
    try:
        full_id, _resolved_name = _resolve_full_container_id(clean)
    except (RuntimeError, ValueError) as exc:
        raise PermissionError(
            f"Cannot verify target container identity before removal: {exc}"
        ) from exc
    if not consume_owner_delete_approval(full_id, force=bool(force)):
        raise PermissionError(
            f"Missing, used, mismatched, or expired owner delete approval for container ID {full_id}"
        )
    args = ["rm", "-f", full_id] if force else ["rm", full_id]
    ok, out, _, timed_out = _docker_run_ex(args, timeout=10.0)
    return {
        "ok": ok,
        "timed_out": timed_out,
        "action": "remove",
        "container": clean,
        "container_id": full_id,
        "detail": out.strip(),
    }


@app.status_provider()
def describe_status(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    st = docker_status()
    cli_found = bool(st.get("cli_found"))
    daemon_ok = bool(st.get("daemon_reachable"))

    if not cli_found:
        return {
            "state": "missing_dependency",
            "mode": "Unavailable (CLI missing)" if is_en else "Недоступен (CLI не найден)",
            "summary": "Docker CLI is not installed or missing from PATH." if is_en else "Docker CLI не установлен или отсутствует в PATH.",
            "dependencies": [
                {"name": "Docker CLI", "status": "missing", "detail": str(st.get("detail") or "")},
                {"name": "Docker Daemon", "status": "missing", "detail": "Requires Docker CLI" if is_en else "Требуется Docker CLI"},
            ],
            "callout": {
                "level": "warn",
                "text": (
                    "Install Docker Desktop / Docker Engine CLI and ensure `docker` is in PATH."
                    if is_en
                    else "Установите Docker Desktop / Docker Engine и убедитесь, что команда `docker` доступна в PATH."
                ),
            },
        }
    if not daemon_ok:
        return {
            "state": "degraded",
            "mode": "CLI only (Daemon offline)" if is_en else "Только CLI (демон остановлен)",
            "summary": "Docker CLI found, but local daemon is unreachable." if is_en else "Docker CLI найден, но локальный демон недоступен.",
            "dependencies": [
                {"name": "Docker CLI", "status": "ok", "detail": "docker"},
                {"name": "Docker Daemon", "status": "degraded", "detail": str(st.get("detail") or "")},
            ],
            "callout": {
                "level": "warn",
                "text": str(st.get("detail") or ("Start Docker Desktop to inspect containers." if is_en else "Запустите Docker Desktop для работы с контейнерами.")),
            },
        }
    return {
        "state": "ready",
        "mode": "4-tier capability policy" if is_en else "4 уровня разрешений",
        "summary": (
            f"Docker daemon connected (Server {st.get('server_version') or '?'})"
            if is_en
            else f"Демон Docker подключён (Server {st.get('server_version') or '?'})"
        ),
        "dependencies": [
            {"name": "Docker CLI", "status": "ok", "detail": "docker"},
            {"name": "Docker Daemon", "status": "ok", "detail": str(st.get("server_version") or "online")},
        ],
    }


@app.service_provider("diagnostics_provider")
def handle_diagnostics(ui_ctx: OwnerUiContext, operation: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation == "stats":
        return docker_stats()
    if operation == "connection_supplement":
        locale = str(params.get("locale") or ui_ctx.locale or "ru").lower()
        is_en = locale.startswith("en")
        st = docker_status()
        cli_ok = bool(st.get("cli_found"))
        daemon_ok = bool(st.get("daemon_reachable"))
        detail_msg = str(st.get("detail") or "")[:200]
        checks = [
            {
                "name": "Docker CLI",
                "ok": cli_ok,
                "detail": "docker executable detected" if (cli_ok and is_en) else (
                    "docker CLI найден" if cli_ok else (detail_msg or ("docker CLI not found" if is_en else "docker CLI не найден"))
                ),
            },
            {
                "name": "Docker Daemon",
                "ok": daemon_ok,
                "detail": (
                    f"Server {st.get('server_version') or 'online'}"
                    if daemon_ok
                    else (detail_msg or ("Docker daemon unreachable" if is_en else "Демон Docker недоступен"))
                )[:240],
            },
        ]
        return {
            "provider_title": "Docker Manager",
            "summary": (
                f"Docker Engine online ({st.get('server_version') or '?'})"
                if daemon_ok and is_en
                else (
                    f"Docker Engine подключён ({st.get('server_version') or '?'})"
                    if daemon_ok
                    else (
                        "Docker CLI / Daemon unavailable"
                        if is_en
                        else "Docker CLI / демон недоступны"
                    )
                )
            ),
            "checks": checks,
        }
    return {"status": describe_status(ui_ctx), "docker": docker_status()}


@app.ui_page("docker")
def render_docker_page(ui_ctx: OwnerUiContext, _params: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    st = docker_status()
    cli_available = bool(st.get("cli_found"))
    daemon_ok = bool(st.get("daemon_reachable"))

    cont = docker_containers(all_containers=True) if daemon_ok else {"available": False, "containers": [], "detail": st.get("detail", "")}
    containers = list(cont.get("containers") or [])
    images = list((docker_images().get("images") or [])) if daemon_ok else []
    volumes = list((docker_volumes().get("volumes") or [])) if daemon_ok else []
    stats_rows = list((docker_stats().get("stats") or [])) if daemon_ok else []

    children: list[dict[str, Any]] = [
        {
            "type": "status",
            "label": "Docker CLI & Engine" if is_en else "Docker CLI и демон",
            "value": (
                f"Connected ({st.get('server_version')})"
                if daemon_ok and st.get("server_version")
                else ("Connected" if daemon_ok else ("CLI only" if cli_available else ("Missing dependency" if is_en else "Зависимость отсутствует")))
            )
            if is_en
            else (
                f"Подключён ({st.get('server_version')})"
                if daemon_ok and st.get("server_version")
                else ("Подключён" if daemon_ok else ("Только CLI" if cli_available else "Зависимость отсутствует"))
            ),
            "tone": "ok" if daemon_ok else "warn",
            "detail": str(
                st.get("detail")
                or (
                    f"Containers: {len(containers)} · Images: {len(images)} · Volumes: {len(volumes)}"
                    if is_en
                    else f"Контейнеров: {len(containers)} · Образов: {len(images)} · Томов: {len(volumes)}"
                )
            ),
        },
        {
            "type": "notice",
            "tone": "neutral",
            "title": "4-Tier Permission Policy" if is_en else "4 уровня разрешений",
            "message": (
                "Default installation grants read + diagnostics (`docker_read`, `docker_diagnostics`). Lifecycle control (`docker_control`) and image/container mutations (`docker_resources`) stay off until explicitly enabled."
                if is_en
                else "При установке по умолчанию выданы только чтение и диагностика (`docker_read`, `docker_diagnostics`). Управление контейнерами (`docker_control`) и ресурсами (`docker_resources`) включаются вручную."
            ),
        },
    ]

    if not daemon_ok:
        children.append({
            "type": "empty",
            "icon": "gateway",
            "title": (
                "Docker CLI Not Installed" if not cli_available else "Docker Daemon Not Reachable"
            )
            if is_en
            else (
                "Docker CLI не найден" if not cli_available else "Демон Docker недоступен"
            ),
            "description": str(st.get("detail") or cont.get("detail") or ""),
        })
    else:
        c_rows = [
            {
                "cells": [
                    str(c.get("Names") or c.get("ID") or ""),
                    str(c.get("Image") or ""),
                    str(c.get("State") or c.get("Status") or ""),
                    str(c.get("Ports") or "—"),
                ],
                "tone": "ok" if str(c.get("State") or "").lower() == "running" else "neutral",
            }
            for c in containers[:80]
        ]
        i_rows = [
            {
                "cells": [
                    str(i.get("Repository") or ""),
                    str(i.get("Tag") or ""),
                    str(i.get("ID") or "")[:12],
                    str(i.get("Size") or ""),
                ]
            }
            for i in images[:50]
        ]
        v_rows = [
            {
                "cells": [
                    str(v.get("Name") or ""),
                    str(v.get("Driver") or ""),
                    str(v.get("Mountpoint") or "—"),
                ]
            }
            for v in volumes[:50]
        ]
        s_rows = [
            {
                "cells": [
                    str(s.get("Name") or s.get("Container") or ""),
                    str(s.get("CPUPerc") or "—"),
                    str(s.get("MemUsage") or "—"),
                    str(s.get("NetIO") or "—"),
                ]
            }
            for s in stats_rows[:40]
        ]
        children.append({
            "type": "tabs",
            "active_tab_id": "containers",
            "children": [
                {
                    "id": "containers",
                    "type": "tab",
                    "title": "Containers" if is_en else "Контейнеры",
                    "badge": str(len(containers)),
                    "children": [
                        {
                            "type": "table",
                            "columns": [
                                "Name" if is_en else "Имя",
                                "Image" if is_en else "Образ",
                                "State" if is_en else "Состояние",
                                "Ports" if is_en else "Порты",
                            ],
                            "rows": c_rows,
                            "empty_message": "No containers found." if is_en else "Контейнеры не найдены.",
                            "max_height": 280,
                        },
                        {
                            "type": "form",
                            "id": "container_ctl",
                            "action_id": "container_op",
                            "title": "Container Lifecycle (requires confirmation)" if is_en else "Управление контейнером (с подтверждением)",
                            "submit_label": "Apply" if is_en else "Выполнить",
                            "fields": [
                                {"type": "field", "id": "container", "field_type": "text", "label": "Container" if is_en else "Контейнер", "required": True},
                                {
                                    "type": "field",
                                    "id": "op",
                                    "field_type": "select",
                                    "label": "Action" if is_en else "Действие",
                                    "value": "restart",
                                    "options": [
                                        {"value": "start", "label": "Start" if is_en else "Запустить"},
                                        {"value": "stop", "label": "Stop" if is_en else "Остановить"},
                                        {"value": "restart", "label": "Restart" if is_en else "Перезапустить"},
                                    ],
                                },
                            ],
                        },
                        {
                            "type": "form",
                            "id": "approve_delete_form",
                            "action_id": "approve_container_delete",
                            "title": (
                                "Approve One-Time Container Delete (180s TTL)"
                                if is_en
                                else "Разрешить одноразовое удаление контейнера (180 с)"
                            ),
                            "submit_label": "Approve Delete" if is_en else "Разрешить удаление",
                            "variant": "danger",
                            "fields": [
                                {"type": "field", "id": "container", "field_type": "text", "label": "Container ID or Name (binds to full ID)" if is_en else "ID или имя контейнера (привязка к полному ID)", "required": True},
                                {"type": "field", "id": "force", "field_type": "toggle", "label": "Allow force (-f)" if is_en else "Разрешить force (-f)", "value": False},
                            ],
                        },
                    ],
                },
                {
                    "id": "images",
                    "type": "tab",
                    "title": "Images & Volumes" if is_en else "Образы и тома",
                    "badge": str(len(images)),
                    "children": [
                        {
                            "type": "table",
                            "columns": ["Repository" if is_en else "Репозиторий", "Tag" if is_en else "Тег", "ID", "Size" if is_en else "Размер"],
                            "rows": i_rows,
                            "empty_message": "No local images found." if is_en else "Локальные образы не найдены.",
                            "max_height": 220,
                        },
                        {
                            "type": "table",
                            "columns": ["Volume" if is_en else "Том", "Driver" if is_en else "Драйвер", "Mountpoint" if is_en else "Точка монтирования"],
                            "rows": v_rows,
                            "empty_message": "No volumes found." if is_en else "Тома не найдены.",
                            "max_height": 180,
                        },
                    ],
                },
                {
                    "id": "diagnostics",
                    "type": "tab",
                    "title": "Diagnostics" if is_en else "Диагностика",
                    "badge": str(len(s_rows)),
                    "children": [
                        {
                            "type": "table",
                            "columns": ["Container" if is_en else "Контейнер", "CPU", "Mem", "Net I/O"],
                            "rows": s_rows,
                            "empty_message": "No running containers for live stats." if is_en else "Нет запущенных контейнеров для статистики.",
                            "max_height": 280,
                        }
                    ],
                },
            ],
        })

    return {
        "ui_schema_version": "1.4",
        "type": "page",
        "title": "Docker Manager" if is_en else "Docker-менеджер",
        "subtitle": "Local Docker inventory & diagnostics" if is_en else "Локальный Docker: инвентарь и диагностика",
        "children": children,
    }


@app.ui_action("container_op", dangerous=True)
def action_container_op(ui_ctx: OwnerUiContext, payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    target = str(payload.get("container") or "").strip()
    op = str(payload.get("op") or "restart").strip().lower()
    if op == "start":
        res = docker_start(target)
    elif op == "stop":
        res = docker_stop(target)
    elif op == "restart":
        res = docker_restart(target)
    else:
        return {"ok": False, "tone": "err", "message": f"Unsupported action: {op}", "refresh": False}
    return {
        "ok": bool(res.get("ok")),
        "tone": "ok" if res.get("ok") else "err",
        "message": str(res.get("detail") or (f"{op}: {target}" if is_en else f"Выполнено {op}: {target}")),
        "refresh": True,
    }


@app.ui_action("approve_container_delete", dangerous=True)
def action_approve_container_delete(ui_ctx: OwnerUiContext, payload: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    target = str(payload.get("container") or "").strip()
    force = bool(payload.get("force", False))
    try:
        entry = grant_owner_delete_approval(target, allow_force=force)
    except (ValueError, RuntimeError, PermissionError, TimeoutError) as exc:
        return {"ok": False, "tone": "err", "message": str(exc), "refresh": False}
    short_id = str(entry.get("container_id") or "")[:12]
    name_note = f" ({entry['container_name_at_grant']})" if entry.get("container_name_at_grant") else ""
    return {
        "ok": True,
        "tone": "ok",
        "message": (
            f"Issued 180s one-time delete approval for container {short_id}{name_note} (force={force})."
            if is_en
            else f"Выдано одноразовое разрешение (180 с) на удаление контейнера {short_id}{name_note} (force={force})."
        ),
        "refresh": True,
    }


@app.island_widget("docker_containers")
def render_docker_island_widget(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    st = docker_status()
    cli_ok = bool(st.get("cli_available"))
    daemon_ok = bool(st.get("daemon_reachable"))
    if not cli_ok or not daemon_ok:
        reason = (
            ("Docker CLI not found" if not cli_ok else "Docker daemon unreachable")
            if is_en
            else ("Docker CLI не найден" if not cli_ok else "Демон Docker недоступен")
        )
        return {
            "ui_schema_version": "1.6",
            "title": "Docker",
            "subtitle": reason,
            "icon": "gateway",
            "availability": "unavailable",
            "availability_reason": reason,
            "status": "Unavailable" if is_en else "Недоступен",
            "compact_value": "Docker: off" if is_en else "Docker: недоступен",
            "tone": "neutral",
            "metrics": [],
            "items": [],
            "actions": [
                {
                    "id": "open_docker_page",
                    "label": "Open" if is_en else "Открыть",
                    "icon": "gateway",
                    "variant": "ghost",
                }
            ],
        }
    cont_res = docker_containers(all_containers=True)
    containers = list(cont_res.get("containers") or [])
    running = sum(1 for c in containers if str(c.get("State") or "").lower() == "running")
    rows = [
        {
            "id": f"c_{idx}",
            "title": str(c.get("Names") or c.get("ID") or "container")[:48],
            "status": str(c.get("State") or "unknown")[:24],
            "tone": "ok" if str(c.get("State") or "").lower() == "running" else "neutral",
            "page_id": "docker",
        }
        for idx, c in enumerate(containers[:3])
    ]
    return {
        "ui_schema_version": "1.6",
        "title": "Docker",
        "subtitle": f"{running}/{len(containers)} running" if is_en else f"Активно: {running} из {len(containers)}",
        "icon": "gateway",
        "availability": "ready",
        "status": f"{running} running" if is_en else f"Запущено: {running}",
        "compact_value": f"Docker · {running}/{len(containers)}",
        "tone": "ok" if running > 0 else "neutral",
        "metrics": [
            {"label": "Running" if is_en else "Активно", "value": str(running), "tone": "ok" if running else "neutral"},
            {"label": "Total" if is_en else "Всего", "value": str(len(containers)), "tone": "neutral"},
        ],
        "items": rows,
        "actions": [
            {
                "id": "open_docker_page",
                "label": "Manage" if is_en else "Управление",
                "icon": "gateway",
                "variant": "secondary",
            }
        ],
    }


if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
