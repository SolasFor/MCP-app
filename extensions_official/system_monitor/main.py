"""Official System Monitor extension (SDK 1.5 separate-process worker)."""
from __future__ import annotations

from collections import deque
import shutil
import subprocess
import sys
import time
from typing import Any

import psutil

from backend.extensions.sdk import ExtensionApp, OwnerUiContext

app = ExtensionApp("system_monitor", "1.2.0", api_version="1.5")

_CPU_HISTORY: deque[float] = deque(maxlen=36)
_RAM_HISTORY: deque[float] = deque(maxlen=36)


def _format_uptime(seconds: int, is_en: bool) -> str:
    days, rem = divmod(max(0, seconds), 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if is_en:
        return f"{days}d {hours}h {mins}m" if days else f"{hours}h {mins}m"
    return f"{days}д {hours}ч {mins}м" if days else f"{hours}ч {mins}м"


def _probe_nvidia_gpu(is_en: bool) -> tuple[bool, str, str]:
    smi = shutil.which("nvidia-smi")
    if not smi:
        return (
            False,
            "Unavailable" if is_en else "Недоступно",
            "GPU metrics unavailable (nvidia-smi not found)." if is_en else "Метрики GPU недоступны (nvidia-smi не найден).",
        )
    kw: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 2,
    }
    if sys.platform == "win32":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        res = subprocess.run(
            [smi, "--query-gpu=name,utilization.gpu,memory.used,memory.total", "--format=csv,noheader,nounits"],
            **kw,
        )
    except (OSError, subprocess.SubprocessError):
        return (
            False,
            "Unavailable" if is_en else "Недоступно",
            "GPU probe failed." if is_en else "Ошибка чтения метрик GPU.",
        )
    first = next((line.strip() for line in (res.stdout or "").splitlines() if line.strip()), "")
    if res.returncode != 0 or not first:
        return (
            False,
            "Unavailable" if is_en else "Недоступно",
            "No active NVIDIA GPU detected." if is_en else "Активный NVIDIA GPU не обнаружен.",
        )
    parts = [p.strip() for p in first.split(",")]
    if len(parts) >= 4:
        return True, f"{parts[1]}%", f"{parts[0]} · VRAM {parts[2]}/{parts[3]} MiB"
    return True, first[:64], first


def _collect_disks() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen_mounts: set[str] = set()
    for part in psutil.disk_partitions(all=False):
        mp = part.mountpoint
        if not mp or mp in seen_mounts:
            continue
        seen_mounts.add(mp)
        try:
            usage = psutil.disk_usage(mp)
        except OSError:
            continue
        items.append({
            "mountpoint": mp,
            "fstype": part.fstype or "",
            "total_gb": round(usage.total / (1024 ** 3), 2),
            "free_gb": round(usage.free / (1024 ** 3), 2),
            "percent": float(usage.percent),
        })
        if len(items) >= 12:
            break
    return items


@app.tool("system_metrics", description="Read CPU, per-core, RAM, partitions, network, GPU, and uptime telemetry.")
def system_metrics() -> dict[str, Any]:
    vm = psutil.virtual_memory()
    root_path = "C:\\" if sys.platform == "win32" else "/"
    disk = psutil.disk_usage(root_path)
    per_core = [round(float(x), 1) for x in psutil.cpu_percent(interval=0.05, percpu=True)]
    cpu_avg = round(sum(per_core) / len(per_core), 1) if per_core else float(psutil.cpu_percent(interval=0.05))
    net = {"bytes_sent_mb": 0.0, "bytes_recv_mb": 0.0}
    try:
        nio = psutil.net_io_counters()
        if nio is not None:
            net = {
                "bytes_sent_mb": round(nio.bytes_sent / (1024 * 1024), 1),
                "bytes_recv_mb": round(nio.bytes_recv / (1024 * 1024), 1),
            }
    except psutil.Error:
        pass
    gpu_ok, gpu_val, gpu_detail = _probe_nvidia_gpu(True)
    return {
        "cpu_percent": float(cpu_avg),
        "cpu_per_core": per_core[:32],
        "cpu_count": int(psutil.cpu_count(logical=True) or 1),
        "ram_total_mb": round(vm.total / (1024 * 1024), 1),
        "ram_used_mb": round(vm.used / (1024 * 1024), 1),
        "ram_percent": float(vm.percent),
        "disk_path": root_path,
        "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        "disk_percent": float(disk.percent),
        "disks": _collect_disks(),
        "network": net,
        "gpu": {"available": gpu_ok, "value": gpu_val, "detail": gpu_detail},
        "uptime_seconds": max(0, int(time.time() - psutil.boot_time())),
    }


@app.tool("top_processes", description="List top processes sorted by RSS memory with CPU and I/O counters.")
def top_processes(limit: int = 10) -> dict[str, Any]:
    cap = max(1, min(int(limit), 25))
    rows: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent", "status"]):
        try:
            info = proc.info
            mem = info.get("memory_info")
            rss_mb = round((mem.rss if mem else 0) / (1024 * 1024), 1)
            io_r_mb = 0.0
            io_w_mb = 0.0
            try:
                io = proc.io_counters()
                if io is not None:
                    io_r_mb = round(io.read_bytes / (1024 * 1024), 1)
                    io_w_mb = round(io.write_bytes / (1024 * 1024), 1)
            except (psutil.Error, AttributeError):
                pass
            rows.append({
                "pid": info["pid"],
                "name": info.get("name") or "",
                "rss_mb": rss_mb,
                "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                "status": str(info.get("status") or ""),
                "io_read_mb": io_r_mb,
                "io_write_mb": io_w_mb,
            })
        except psutil.Error:
            continue
    rows.sort(key=lambda r: float(r["rss_mb"]), reverse=True)
    return {"processes": rows[:cap]}


@app.ui_provider()
def describe_ui() -> dict[str, Any]:
    m = system_metrics()
    return {
        "status": f"CPU {m['cpu_percent']}% | RAM {m['ram_percent']}%",
        "metrics": m,
    }


@app.status_provider()
def describe_status(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    m = system_metrics()
    gpu_ok, gpu_val, gpu_detail = _probe_nvidia_gpu(is_en)
    return {
        "state": "ready",
        "mode": "psutil live" if is_en else "psutil в реальном времени",
        "summary": (
            f"CPU {m['cpu_percent']:.1f}% · RAM {m['ram_percent']:.1f}% · Disks {len(m['disks'])}"
            if is_en
            else f"CPU {m['cpu_percent']:.1f}% · RAM {m['ram_percent']:.1f}% · Диски: {len(m['disks'])}"
        ),
        "dependencies": [
            {"name": "psutil", "status": "ok", "detail": f"v{psutil.__version__}"},
            {
                "name": "NVIDIA GPU (nvidia-smi)",
                "status": "ok" if gpu_ok else "degraded",
                "detail": f"{gpu_val} · {gpu_detail}" if gpu_ok else gpu_detail,
            },
        ],
    }


@app.service_provider("metrics_provider")
def handle_metrics_provider(_ui_ctx: OwnerUiContext, operation: str, _params: dict[str, Any]) -> dict[str, Any]:
    if operation in ("snapshot", "host_metrics", ""):
        return system_metrics()
    return {"metrics": system_metrics()}


@app.service_provider("diagnostics_provider")
def handle_diagnostics_provider(ui_ctx: OwnerUiContext, operation: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation == "top_processes":
        limit = int(params.get("limit") or 10)
        return top_processes(limit=limit)
    if operation == "connection_supplement":
        locale = str(params.get("locale") or ui_ctx.locale or "ru").lower()
        is_en = locale.startswith("en")
        m = system_metrics()
        cpu_pct = float(m["cpu_percent"])
        ram_pct = float(m["ram_percent"])
        ram_used_gb = round(float(m.get("ram_used_mb", 0.0)) / 1024.0, 1)
        ram_total_gb = round(float(m.get("ram_total_mb", 0.0)) / 1024.0, 1)
        disks = m.get("disks") or []
        max_disk_pct = max((float(d.get("percent", 0.0)) for d in disks), default=0.0)
        min_free_gb = min((float(d.get("free_gb", 0.0)) for d in disks), default=0.0)
        net = m.get("network") or {}
        gpu_ok, gpu_val, gpu_detail = _probe_nvidia_gpu(is_en)
        checks: list[dict[str, Any]] = [
            {
                "name": "Host CPU & RAM" if is_en else "Нагрузка CPU и RAM",
                "ok": cpu_pct < 92.0 and ram_pct < 92.0,
                "detail": (
                    f"CPU {cpu_pct:.1f}% · RAM {ram_pct:.1f}% ({ram_used_gb}/{ram_total_gb} GB)"
                    if is_en
                    else f"CPU {cpu_pct:.1f}% · RAM {ram_pct:.1f}% ({ram_used_gb}/{ram_total_gb} ГБ)"
                ),
            },
            {
                "name": "Local Storage" if is_en else "Локальные диски",
                "ok": not disks or max_disk_pct < 95.0,
                "detail": (
                    f"{len(disks)} volumes · min free {min_free_gb:.1f} GB"
                    if is_en
                    else f"Томов: {len(disks)} · минимум свободно {min_free_gb:.1f} ГБ"
                ),
            },
            {
                "name": "Network Counters" if is_en else "Сетевые счётчики",
                "ok": True,
                "detail": (
                    f"sent {net.get('bytes_sent_mb', 0.0)} MB · recv {net.get('bytes_recv_mb', 0.0)} MB"
                    if is_en
                    else f"отпр. {net.get('bytes_sent_mb', 0.0)} МБ · получ. {net.get('bytes_recv_mb', 0.0)} МБ"
                ),
            },
        ]
        if gpu_ok:
            checks.append({
                "name": "GPU (nvidia-smi)",
                "ok": True,
                "detail": f"{gpu_val} · {gpu_detail}"[:240],
            })
        return {
            "provider_title": "System Monitor" if is_en else "Системный монитор",
            "summary": (
                f"Host health: CPU {cpu_pct:.1f}% · RAM {ram_pct:.1f}%"
                if is_en
                else f"Ресурсы хоста: CPU {cpu_pct:.1f}% · RAM {ram_pct:.1f}%"
            ),
            "checks": checks,
        }
    st = describe_status(ui_ctx)
    return {"status": st, "metrics": system_metrics(), "processes": top_processes(limit=10)["processes"]}


def _pct_tone(val: float) -> str:
    if val >= 90.0:
        return "err"
    if val >= 75.0:
        return "warn"
    return "ok"


@app.ui_page("monitor")
def render_monitor_page(ui_ctx: OwnerUiContext, _params: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    m = system_metrics()
    _CPU_HISTORY.append(round(float(m["cpu_percent"]), 1))
    _RAM_HISTORY.append(round(float(m["ram_percent"]), 1))

    net = m.get("network") or {}
    net_hint = (
        f"↑ {net.get('bytes_sent_mb', 0.0)} MB · ↓ {net.get('bytes_recv_mb', 0.0)} MB"
        if is_en
        else f"↑ {net.get('bytes_sent_mb', 0.0)} МБ · ↓ {net.get('bytes_recv_mb', 0.0)} МБ"
    )
    gpu_ok, gpu_val, gpu_detail = _probe_nvidia_gpu(is_en)

    disks = m.get("disks") or []
    disk_rows = [
        {
            "cells": [
                str(d["mountpoint"]),
                str(d["fstype"] or "—"),
                f"{d['free_gb']} / {d['total_gb']} GB" if is_en else f"{d['free_gb']} / {d['total_gb']} ГБ",
                f"{d['percent']:.1f}%",
            ],
            "tone": _pct_tone(float(d["percent"])),
        }
        for d in disks
    ]

    procs = top_processes(limit=15).get("processes") or []
    unit_mb = "MB" if is_en else "МБ"
    proc_rows = [
        {
            "cells": [
                str(p["pid"]),
                str(p["name"]),
                f"{p['rss_mb']} {unit_mb}",
                f"{p['cpu_percent']:.1f}%",
                f"{p['io_read_mb']}/{p['io_write_mb']} {unit_mb}",
            ]
        }
        for p in procs
    ]

    return {
        "ui_schema_version": "1.4",
        "type": "page",
        "title": "System Monitor" if is_en else "Системный монитор",
        "subtitle": (
            f"Uptime {_format_uptime(m['uptime_seconds'], True)} · Net {net_hint}"
            if is_en
            else f"Аптайм {_format_uptime(m['uptime_seconds'], False)} · Сеть {net_hint}"
        ),
        "refresh_interval_ms": 5000,
        "children": [
            {
                "type": "tabs",
                "active_tab_id": "overview",
                "children": [
                    {
                        "id": "overview",
                        "type": "tab",
                        "title": "Overview" if is_en else "Обзор",
                        "children": [
                            {
                                "type": "metric",
                                "label": "CPU",
                                "value": f"{m['cpu_percent']:.1f}%",
                                "hint": f"{m['cpu_count']} cores" if is_en else f"{m['cpu_count']} ядер",
                                "tone": _pct_tone(m["cpu_percent"]),
                                "progress": m["cpu_percent"],
                            },
                            {
                                "type": "metric",
                                "label": "RAM",
                                "value": f"{m['ram_percent']:.1f}%",
                                "hint": (
                                    f"{m['ram_used_mb']:.0f} / {m['ram_total_mb']:.0f} MB"
                                    if is_en
                                    else f"{m['ram_used_mb']:.0f} / {m['ram_total_mb']:.0f} МБ"
                                ),
                                "tone": _pct_tone(m["ram_percent"]),
                                "progress": m["ram_percent"],
                            },
                            {
                                "type": "metric",
                                "label": ("Disk " if is_en else "Диск ") + str(m["disk_path"]),
                                "value": f"{m['disk_percent']:.1f}%",
                                "hint": f"{m['disk_free_gb']} GB free" if is_en else f"Свободно {m['disk_free_gb']} ГБ",
                                "tone": _pct_tone(m["disk_percent"]),
                                "progress": m["disk_percent"],
                            },
                            {
                                "type": "metric",
                                "label": "GPU",
                                "value": gpu_val,
                                "hint": gpu_detail,
                                "tone": "accent" if gpu_ok else "neutral",
                            },
                            {
                                "type": "chart",
                                "kind": "sparkline",
                                "title": "CPU & RAM History" if is_en else "История CPU и RAM",
                                "unit": "%",
                                "series": [
                                    {"name": "CPU", "tone": "accent", "points": list(_CPU_HISTORY)},
                                    {"name": "RAM", "tone": "ok", "points": list(_RAM_HISTORY)},
                                ],
                                "empty_message": "Collecting samples..." if is_en else "Сбор образцов...",
                            },
                        ],
                    },
                    {
                        "id": "disks_net",
                        "type": "tab",
                        "title": "Disks & Network" if is_en else "Диски и сеть",
                        "badge": str(len(disk_rows)),
                        "children": [
                            {
                                "type": "status",
                                "label": "Network I/O" if is_en else "Сетевой обмен",
                                "value": net_hint,
                                "tone": "ok",
                            },
                            {
                                "type": "table",
                                "columns": [
                                    "Mount" if is_en else "Точка",
                                    "FS" if is_en else "ФС",
                                    "Free / Total" if is_en else "Свободно / Всего",
                                    "Used" if is_en else "Занято",
                                ],
                                "rows": disk_rows,
                                "empty_message": "No disks found." if is_en else "Диски не найдены.",
                                "max_height": 300,
                            },
                        ],
                    },
                    {
                        "id": "processes",
                        "type": "tab",
                        "title": "Processes" if is_en else "Процессы",
                        "badge": str(len(proc_rows)),
                        "children": [
                            {
                                "type": "table",
                                "columns": [
                                    "PID",
                                    "Process" if is_en else "Процесс",
                                    "RSS",
                                    "CPU",
                                    "I/O (R/W)",
                                ],
                                "rows": proc_rows,
                                "empty_message": "No accessible processes." if is_en else "Нет доступных процессов.",
                                "max_height": 340,
                            }
                        ],
                    },
                ],
            }
        ],
    }


@app.dashboard_widget("sys_summary")
def render_dashboard_widget(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    m = system_metrics()
    max_load = max(float(m["cpu_percent"]), float(m["ram_percent"]))
    return {
        "ui_schema_version": "1.4",
        "title": "System Monitor" if is_en else "Системный монитор",
        "status": f"CPU {m['cpu_percent']:.0f}% · RAM {m['ram_percent']:.0f}%",
        "tone": _pct_tone(max_load),
        "metrics": [
            {"label": "CPU", "value": f"{m['cpu_percent']:.1f}%", "tone": _pct_tone(m["cpu_percent"])},
            {"label": "RAM", "value": f"{m['ram_percent']:.1f}%", "tone": _pct_tone(m["ram_percent"])},
            {"label": "Disk" if is_en else "Диск", "value": f"{m['disk_free_gb']} GB" if is_en else f"{m['disk_free_gb']} ГБ"},
        ],
    }


if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
