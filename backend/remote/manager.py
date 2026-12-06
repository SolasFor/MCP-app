"""Fail-closed Remote Management orchestrator: devices, SSH jobs, SFTP, services & metrics."""
from __future__ import annotations

import base64
import getpass
import inspect
import os
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from app.core.redaction import SecretRedactor
from backend.remote.models import (
    DeviceProfile,
    RemoteJobRecord,
    canonical_endpoint_key,
    contains_shell_metacharacters,
    validate_device_id,
    validate_host,
    validate_service_name,
    validate_ssh_username,
)
from backend.remote.ssh_client import SSHConnectionError, SSHConnectionManager, SSHTrustPolicy
from backend.remote.store import DeviceStore


_LINUX_METRICS_CMD = (
    "sh -c 'uname -a; "
    "echo __UP__; cat /proc/uptime 2>/dev/null || uptime; "
    "echo __MEM__; head -n 5 /proc/meminfo 2>/dev/null || true; "
    "echo __DF__; df -kP / 2>/dev/null | tail -n 2 || true'"
)
_WINDOWS_METRICS_CMD = (
    'powershell.exe -NoProfile -NonInteractive -Command "'
    "$os=Get-CimInstance Win32_OperatingSystem; "
    "$up=[int]((Get-Date)-$os.LastBootUpTime).TotalSeconds; "
    "$disk=Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object -First 1 DeviceID,FreeSpace,Size; "
    "Write-Output '__WIN_METRICS__'; "
    "Write-Output ('OS='+$os.Caption+' '+$os.Version); "
    "Write-Output ('UPTIME_S='+$up); "
    "Write-Output ('MEM_TOTAL_KB='+$os.TotalVisibleMemorySize); "
    "Write-Output ('MEM_FREE_KB='+$os.FreePhysicalMemory); "
    "if($disk){Write-Output ('DISK='+$disk.DeviceID+' free='+$disk.FreeSpace+' size='+$disk.Size)}\""
)
_LINUX_SYSTEMCTL_LIST_CMD = (
    "sh -c 'systemctl list-units --type=service --no-pager --plain | head -n 40'"
)
_LINUX_SERVICE_LIST_CMD = "sh -c 'service --status-all 2>&1 | head -n 40'"
_WINDOWS_SC_LIST_CMD = "cmd.exe /d /c sc.exe query state= all"
_WIN_SVC_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")


def _parse_linux_metrics(text: str) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    section = ""
    df_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line in ("__UP__", "__MEM__", "__DF__"):
            section = line
            continue
        if not line:
            continue
        if section == "__UP__" and "uptime_seconds" not in parsed:
            first_tok = line.split()[0]
            try:
                parsed["uptime_seconds"] = int(float(first_tok))
            except ValueError:
                pass
        elif section == "__MEM__":
            m = re.match(r"^(MemTotal|MemAvailable|MemFree):\s+(\d+)\s+kB", line)
            if m:
                parsed[m.group(1).lower() + "_kb"] = int(m.group(2))
        elif section == "__DF__":
            df_lines.append(line)
    if df_lines:
        parsed["disk_summary"] = df_lines[-1]
    return parsed


def _parse_windows_metrics(text: str) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        if key == "OS":
            parsed["os_caption"] = val.strip()
        elif key == "UPTIME_S":
            try:
                parsed["uptime_seconds"] = int(val.strip())
            except ValueError:
                pass
        elif key == "MEM_TOTAL_KB":
            try:
                parsed["memtotal_kb"] = int(val.strip())
            except ValueError:
                pass
        elif key == "MEM_FREE_KB":
            try:
                parsed["memfree_kb"] = int(val.strip())
            except ValueError:
                pass
        elif key == "DISK":
            parsed["disk_summary"] = val.strip()
    return parsed


def _parse_linux_services(text: str, *, mode: str) -> list[dict[str, str]]:
    services: list[dict[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if mode == "systemctl":
            parts = line.split()
            if parts and parts[0].endswith(".service"):
                name = parts[0][:-len(".service")]
                state = parts[2] if len(parts) >= 3 else "unknown"
                services.append({"name": name, "state": state})
        else:
            m = re.match(r"^\[\s*([+-?])\s*\]\s+(\S+)$", line)
            if m:
                state = "active" if m.group(1) == "+" else ("inactive" if m.group(1) == "-" else "unknown")
                services.append({"name": m.group(2), "state": state})
    return services[:40]


def _parse_windows_services(text: str) -> list[dict[str, str]]:
    services: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("SERVICE_NAME:"):
            if cur.get("name"):
                services.append(cur)
                if len(services) >= 40:
                    cur = {}
                    break
            cur = {"name": line.split(":", 1)[1].strip(), "state": "unknown"}
        elif line.startswith("STATE") and ":" in line and cur:
            state_part = line.split(":", 1)[1].strip().split()
            cur["state"] = state_part[-1].lower() if state_part else "unknown"
    if cur.get("name") and len(services) < 40:
        services.append(cur)
    return services


class RemoteManager:
    """Authorized controller for remote SSH/SFTP targets, metrics, services, and background jobs."""

    def __init__(
        self,
        store: DeviceStore | None = None,
        *,
        ssh_client: SSHConnectionManager | None = None,
        redactor: SecretRedactor | None = None,
        live_client_authorizer: Callable[..., str] | None = None,
    ) -> None:
        self.store = store or DeviceStore()
        self._redactor = redactor or SecretRedactor()
        self.ssh = ssh_client or SSHConnectionManager(self.store)
        self.live_client_authorizer = live_client_authorizer
        self._lock = threading.RLock()
        self._jobs: dict[str, RemoteJobRecord] = {}
        self._logs: dict[str, deque[str]] = {}
        self._register_secrets()

    def _register_secrets(self) -> None:
        for secret in self.store.collect_secret_values():
            self._redactor.register(secret)

    def _log(self, device_id: str, line: str) -> None:
        clean = self._redactor.redact_text(line)
        with self._lock:
            buf = self._logs.setdefault(device_id, deque(maxlen=250))
            buf.append(clean)

    def get_logs(self, device_id: str) -> list[str]:
        with self._lock:
            return list(self._logs.get(device_id, ()))

    def _effective_client_profile(
        self,
        *,
        client_id: str,
        client_profile: str,
        from_oauth: bool,
        tool_name: str,
    ) -> str:
        is_owner = (not from_oauth) and client_id == "owner"
        if is_owner:
            return "full"
        if from_oauth and client_id in ("", "owner"):
            raise PermissionError("OAuth caller cannot impersonate local owner")
        if self.live_client_authorizer is not None:
            sig = inspect.signature(self.live_client_authorizer)
            if len(sig.parameters) >= 2:
                live_profile = str(self.live_client_authorizer(client_id, tool_name))
            else:
                live_profile = str(self.live_client_authorizer(client_id))
            return live_profile
        return client_profile

    @staticmethod
    def _is_device_visible_for_client(dev: DeviceProfile, client_id: str, eff_profile: str) -> bool:
        if not dev.allow_oauth_clients:
            return False
        if dev.allowed_clients and client_id not in dev.allowed_clients:
            return False
        return not (dev.min_profile == "full" and eff_profile != "full")

    def _authorize(
        self,
        device_id: str,
        *,
        client_id: str,
        client_profile: str,
        need_permission: str = "",
        from_oauth: bool = False,
        tool_name: str = "",
    ) -> tuple[DeviceProfile, str]:
        clean_id = validate_device_id(device_id)
        is_owner = (not from_oauth) and client_id == "owner"
        eff_profile = self._effective_client_profile(
            client_id=client_id,
            client_profile=client_profile,
            from_oauth=from_oauth,
            tool_name=tool_name,
        )
        dev = self.store.get(clean_id, strict=True)
        if dev is None:
            raise KeyError(f"Unknown remote device: {clean_id}")
        if not dev.enabled:
            raise PermissionError(f"Device {clean_id!r} is disabled")
        if not is_owner:
            self._enforce_oauth_device_access(dev, clean_id, client_id, eff_profile)
        if need_permission and not getattr(dev.permissions, need_permission, False):
            raise PermissionError(f"Device {clean_id!r} does not grant '{need_permission}' permission")
        return dev, eff_profile

    @staticmethod
    def _enforce_oauth_device_access(
        dev: DeviceProfile,
        clean_id: str,
        client_id: str,
        eff_profile: str,
    ) -> None:
        if eff_profile == "safe":
            raise PermissionError("Safe OAuth profile cannot access remote devices")
        if not dev.allow_oauth_clients:
            raise PermissionError(
                f"Device {clean_id!r} is deny-by-default for OAuth clients (enable explicit grant first)"
            )
        if dev.min_profile == "full" and eff_profile != "full":
            raise PermissionError(f"Device {clean_id!r} requires Full Access OAuth profile")
        if dev.allowed_clients and client_id not in dev.allowed_clients:
            raise PermissionError(f"Client {client_id!r} is not allowed on device {clean_id!r}")

    @staticmethod
    def _validate_command_for_profile(device: DeviceProfile, command: str, *, client_id: str, client_profile: str, from_oauth: bool = False) -> str:
        cmd = (command or "").strip()
        if not cmd:
            raise ValueError("Command must not be empty")
        is_owner = (not from_oauth) and client_id == "owner"
        if not is_owner and client_profile != "full":
            if contains_shell_metacharacters(cmd):
                raise PermissionError("Shell metacharacters prohibited in allowlist profile")
            if not device.allowed_commands or cmd not in device.allowed_commands:
                raise PermissionError("Command is not in device allowed_commands allowlist")
        return cmd

    @staticmethod
    def _device_allows_legacy_ssh(
        dev: DeviceProfile,
        *,
        effective_user: str,
        command: str,
        client_id: str,
        client_profile: str,
        from_oauth: bool,
    ) -> bool:
        if not dev.enabled or not dev.permissions.execute:
            return False
        if dev.username:
            actual_user = effective_user or validate_ssh_username(getpass.getuser(), required=False)
            if actual_user != dev.username:
                return False
        try:
            if from_oauth:
                RemoteManager._enforce_oauth_device_access(dev, dev.device_id, client_id, client_profile)
            RemoteManager._validate_command_for_profile(
                dev,
                command,
                client_id=client_id,
                client_profile=client_profile,
                from_oauth=from_oauth,
            )
        except PermissionError:
            return False
        return True

    @staticmethod
    def _normalize_known_hosts_path(raw: str) -> str:
        clean = (raw or "").strip()
        if not clean:
            return ""
        return os.path.normcase(os.path.abspath(os.path.expanduser(clean)))

    def _extract_device_trust(self, dev: DeviceProfile) -> tuple[tuple[str, str, str] | None, str]:
        pinned = (
            (
                dev.pinned_host_key_algorithm,
                dev.pinned_host_key_sha256,
                dev.pinned_host_key_base64,
            )
            if dev.has_pinned_host_key()
            else None
        )
        kh = dev.known_hosts_path
        if not kh and pinned is not None and self.store.managed_known_hosts_path.exists():
            kh = str(self.store.managed_known_hosts_path)
        return pinned, kh

    def _merge_endpoint_trust(
        self, clean_host: str, port_num: int, matching: list[DeviceProfile]
    ) -> SSHTrustPolicy:
        first_pin, first_kh = self._extract_device_trust(matching[0])
        first_norm_kh = self._normalize_known_hosts_path(first_kh)
        for dev in matching[1:]:
            pin, kh = self._extract_device_trust(dev)
            if pin != first_pin or self._normalize_known_hosts_path(kh) != first_norm_kh:
                raise PermissionError(
                    f"Conflicting SSH host-key trust policies across registered devices for {clean_host}:{port_num}"
                )
        policy = SSHTrustPolicy(
            registered=True,
            known_hosts_path=first_kh,
            pinned=first_pin,
            device_ids=tuple(sorted(d.device_id for d in matching)),
        )
        SSHConnectionManager.validate_host_key_trust_policy(host=clean_host, port=port_num, policy=policy)
        return policy

    def resolve_legacy_ssh_trust_policy(self, *, effective_host: str, effective_port: int) -> SSHTrustPolicy:
        """Resolve unified SSH host-key trust policy for an endpoint against DeviceStore."""
        clean_host = validate_host(effective_host)
        port_num = int(effective_port)
        target_key = canonical_endpoint_key(clean_host, port_num, "")[:2]
        devices = self.store.load_all(strict=True)
        matching = [
            dev for dev in devices.values() if canonical_endpoint_key(dev.host, dev.port, "")[:2] == target_key
        ]
        if not matching:
            return SSHTrustPolicy(registered=False)
        return self._merge_endpoint_trust(clean_host, port_num, matching)

    def authorize_legacy_ssh_endpoint(
        self,
        *,
        effective_host: str,
        effective_port: int,
        effective_user: str,
        command: str,
        client_id: str,
        client_profile: str,
        from_oauth: bool = True,
    ) -> SSHTrustPolicy:
        """Enforce registered DeviceProfile permissions and unified host-key trust for legacy SSH tools."""
        clean_host = validate_host(effective_host)
        port_num = int(effective_port)
        target_key = canonical_endpoint_key(clean_host, port_num, "")[:2]
        devices = self.store.load_all(strict=True)
        matching = [
            dev
            for dev in devices.values()
            if canonical_endpoint_key(dev.host, dev.port, "")[:2] == target_key
        ]
        if not matching:
            return SSHTrustPolicy(registered=False)
        policy = self._merge_endpoint_trust(clean_host, port_num, matching)
        for dev in matching:
            if self._device_allows_legacy_ssh(
                dev,
                effective_user=effective_user,
                command=command,
                client_id=client_id,
                client_profile=client_profile,
                from_oauth=from_oauth,
            ):
                return policy
        raise PermissionError(
            f"Target SSH endpoint {clean_host}:{port_num} is restricted by DeviceProfile permissions"
        )

    def list_devices(
        self,
        *,
        group: str = "",
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        is_owner = (not from_oauth) and client_id == "owner"
        eff_profile = self._effective_client_profile(
            client_id=client_id,
            client_profile=client_profile,
            from_oauth=from_oauth,
            tool_name="device_list",
        )
        if not is_owner and eff_profile == "safe":
            raise PermissionError("Safe OAuth profile cannot list remote devices")
        grp = (group or "").strip().lower()
        rows: list[dict[str, Any]] = []
        for dev in self.store.load_all(strict=True).values():
            if grp and dev.group.lower() != grp:
                continue
            if not is_owner and not self._is_device_visible_for_client(dev, client_id, eff_profile):
                continue
            d = dev.to_dict()
            d.pop("password_ref", None)
            d.pop("passphrase_ref", None)
            rows.append(d)
        return {"devices": rows}

    def device_info(
        self,
        device_id: str,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            from_oauth=from_oauth,
            tool_name="device_info",
        )
        data = dev.to_dict()
        if from_oauth or client_id != "owner":
            data.pop("password_ref", None)
            data.pop("passphrase_ref", None)
        data["logs"] = self.get_logs(dev.device_id)
        return data

    def device_health(
        self,
        device_id: str,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            from_oauth=from_oauth,
            tool_name="device_health",
        )
        try:
            res = self.ssh.probe_health(dev)
            self._log(dev.device_id, f"[health] ok latency={res['latency_ms']}ms")
            return res
        except Exception as exc:
            msg = self._redactor.redact_text(str(exc))
            self._log(dev.device_id, f"[health] failed: {msg}")
            raise

    def ssh_execute(
        self,
        device_id: str,
        command: str,
        *,
        timeout: int = 12,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, eff_profile = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="execute",
            from_oauth=from_oauth,
            tool_name="ssh_execute",
        )
        cmd = self._validate_command_for_profile(
            dev, command, client_id=client_id, client_profile=eff_profile, from_oauth=from_oauth
        )
        res = self.ssh.run_command(dev, cmd, timeout=timeout)
        res["stdout"] = self._redactor.redact_text(res["stdout"])
        res["stderr"] = self._redactor.redact_text(res["stderr"])
        self._log(dev.device_id, f"[exec] client={client_id} exit={res['exit_code']}")
        return {"device_id": dev.device_id, **res}

    def ssh_task_start(
        self,
        device_id: str,
        command: str,
        *,
        timeout: int = 60,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, eff_profile = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="execute",
            from_oauth=from_oauth,
            tool_name="ssh_task_start",
        )
        cmd = self._validate_command_for_profile(
            dev, command, client_id=client_id, client_profile=eff_profile, from_oauth=from_oauth
        )
        job_id = secrets.token_hex(8)
        rec = RemoteJobRecord(
            job_id=job_id,
            device_id=dev.device_id,
            command_redacted=self._redactor.redact_text(cmd.split()[0] + " …") if " " in cmd else cmd,
            state="running",
            started_at=time.time(),
        )
        with self._lock:
            self._jobs[job_id] = rec

        def _worker() -> None:
            try:
                live_dev, live_prof = self._authorize(
                    device_id,
                    client_id=client_id,
                    client_profile=eff_profile,
                    need_permission="execute",
                    from_oauth=from_oauth,
                    tool_name="ssh_task_start",
                )
                if (
                    live_dev.host,
                    live_dev.port,
                    live_dev.username,
                    live_dev.pinned_host_key_sha256,
                ) != (dev.host, dev.port, dev.username, dev.pinned_host_key_sha256):
                    raise PermissionError("Device SSH endpoint or host key pin changed before task dispatch")
                live_cmd = self._validate_command_for_profile(
                    live_dev, cmd, client_id=client_id, client_profile=live_prof, from_oauth=from_oauth
                )
                res = self.ssh.run_command(live_dev, live_cmd, timeout=timeout)
                with self._lock:
                    if rec.state == "cancelled":
                        return
                    rec.exit_code = int(res["exit_code"])
                    rec.output = self._redactor.redact_text((res["stdout"] + "\n" + res["stderr"]).strip())
                    rec.state = "succeeded" if rec.exit_code == 0 else "failed"
                    rec.finished_at = time.time()
            except SSHConnectionError as exc:
                with self._lock:
                    if rec.state == "cancelled":
                        return
                    rec.state = "disconnected"
                    rec.disconnect_note = (
                        f"{exc}. Remote process stop/resume cannot be confirmed after SSH disconnect."
                    )
                    rec.finished_at = time.time()
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    if rec.state == "cancelled":
                        return
                    rec.state = "failed"
                    rec.output = self._redactor.redact_text(str(exc))
                    rec.finished_at = time.time()

        threading.Thread(target=_worker, daemon=True).start()
        return rec.to_dict()

    def job_status(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            rec = self._jobs.get(job_id)
            if rec is None:
                raise KeyError(f"Unknown remote job: {job_id}")
            return rec.to_dict()

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            rec = self._jobs.get(job_id)
            if rec is None:
                raise KeyError(f"Unknown remote job: {job_id}")
            if rec.state == "running":
                rec.state = "cancelled"
                rec.disconnect_note = "Cancelled locally by operator; remote process stop cannot be confirmed."
                rec.finished_at = time.time()
            return rec.to_dict()

    def sftp_list(
        self,
        device_id: str,
        path: str,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="sftp_read",
            from_oauth=from_oauth,
            tool_name="sftp_list",
        )
        res = self.ssh.sftp_list(dev, path)
        self._log(dev.device_id, f"[sftp_list] path={res['path']} entries={len(res['entries'])}")
        return res

    def sftp_download(
        self,
        device_id: str,
        path: str,
        *,
        as_base64: bool = False,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="sftp_read",
            from_oauth=from_oauth,
            tool_name="sftp_download",
        )
        res = self.ssh.sftp_download(dev, path, as_base64=as_base64)
        if not as_base64:
            res["content"] = self._redactor.redact_text(res["content"])
        self._log(dev.device_id, f"[sftp_download] path={res['path']} bytes={res['size_bytes']}")
        return res

    def sftp_upload(
        self,
        device_id: str,
        path: str,
        content: str,
        *,
        encoding: str = "utf-8",
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="sftp_write",
            from_oauth=from_oauth,
            tool_name="sftp_upload",
        )
        raw = base64.b64decode(content) if encoding.lower() == "base64" else content.encode("utf-8")
        res = self.ssh.sftp_upload(dev, path, raw)
        self._log(dev.device_id, f"[sftp_upload] path={res['path']} bytes={res['bytes_written']}")
        return res

    def _persist_probed_capabilities(self, snapshot: DeviceProfile, probe: Any) -> DeviceProfile:
        with self._lock:
            latest = self.store.get(snapshot.device_id, strict=True)
            if latest is not None and (
                latest.host,
                latest.port,
                latest.username,
                latest.pinned_host_key_sha256,
            ) == (
                snapshot.host,
                snapshot.port,
                snapshot.username,
                snapshot.pinned_host_key_sha256,
            ):
                latest.detected_os = probe.detected_os
                latest.detected_capabilities = tuple(probe.capabilities)
                self.store.upsert(latest)
                return latest
        snapshot.detected_os = probe.detected_os
        snapshot.detected_capabilities = tuple(probe.capabilities)
        return snapshot

    def probe_capabilities(
        self,
        device_id: str,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            from_oauth=from_oauth,
            tool_name="probe_capabilities",
        )
        probe = self.ssh.probe_capabilities(dev)
        if not from_oauth and client_id == "owner":
            self._persist_probed_capabilities(dev, probe)
        self._log(dev.device_id, f"[probe] os={probe.detected_os} caps={','.join(probe.capabilities)}")
        return {
            "device_id": dev.device_id,
            "detected_os": probe.detected_os,
            "os_detail": self._redactor.redact_text(probe.os_detail),
            "capabilities": list(probe.capabilities),
            "warnings": list(probe.warnings),
        }

    def _resolve_device_platform(
        self,
        dev: DeviceProfile,
        *,
        required_by_os: dict[str, tuple[str, ...]],
        operation: str,
        persist: bool = True,
    ) -> DeviceProfile:
        if dev.detected_os == "unknown":
            raise PermissionError(
                f"Device {dev.device_id!r} OS is unknown; refusing cross-OS guessing for {operation}"
            )
        if not dev.detected_os:
            probe = self.ssh.probe_capabilities(dev)
            if persist:
                dev = self._persist_probed_capabilities(dev, probe)
            else:
                dev.detected_os = probe.detected_os
                dev.detected_capabilities = tuple(probe.capabilities)
            self._log(dev.device_id, f"[probe] os={probe.detected_os} caps={','.join(probe.capabilities)}")
        if dev.detected_os not in ("linux", "windows"):
            raise PermissionError(
                f"Device {dev.device_id!r} OS ({dev.detected_os or 'unknown'}) is not supported for {operation}"
            )
        required_caps = required_by_os.get(dev.detected_os, ())
        caps = set(dev.detected_capabilities)
        if not any(cap in caps for cap in required_caps):
            raise PermissionError(
                f"Device {dev.device_id!r} ({dev.detected_os}) lacks required capability {required_caps} for {operation}"
            )
        return dev

    def remote_metrics(
        self,
        device_id: str,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="metrics",
            from_oauth=from_oauth,
            tool_name="remote_metrics",
        )
        dev = self._resolve_device_platform(
            dev,
            required_by_os={
                "linux": ("linux_metrics",),
                "windows": ("windows_metrics", "windows_powershell"),
            },
            operation="remote_metrics",
            persist=(not from_oauth) and client_id == "owner",
        )
        caps = set(dev.detected_capabilities)
        if dev.detected_os == "windows":
            if not ({"windows_metrics", "windows_powershell"} & caps):
                raise PermissionError(f"Device {dev.device_id!r} lacks Windows metrics capability")
            res = self.ssh.run_command(dev, _WINDOWS_METRICS_CMD, timeout=10)
            stdout_clean = self._redactor.redact_text(res["stdout"].strip())
            marker_ok = res["exit_code"] == 0 and "__WIN_METRICS__" in stdout_clean
            parsed = _parse_windows_metrics(stdout_clean) if marker_ok else {}
            status = "ok" if (marker_ok and parsed) else "unavailable"
        else:
            if "linux_metrics" not in caps:
                raise PermissionError(f"Device {dev.device_id!r} lacks Linux metrics capability")
            res = self.ssh.run_command(dev, _LINUX_METRICS_CMD, timeout=8)
            stdout_clean = self._redactor.redact_text(res["stdout"].strip())
            parsed = _parse_linux_metrics(stdout_clean) if res["exit_code"] == 0 else {}
            status = "ok" if (res["exit_code"] == 0 and bool(stdout_clean)) else "unavailable"
        self._log(dev.device_id, f"[metrics] os={dev.detected_os} exit={res['exit_code']} status={status}")
        return {
            "device_id": dev.device_id,
            "os": dev.detected_os,
            "status": status,
            "exit_code": res["exit_code"],
            "metrics_text": stdout_clean,
            "metrics": parsed,
        }

    def remote_service_list(
        self,
        device_id: str,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        dev, _ = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="service_control",
            from_oauth=from_oauth,
            tool_name="remote_service_list",
        )
        dev = self._resolve_device_platform(
            dev,
            required_by_os={
                "linux": ("linux_systemctl", "linux_service"),
                "windows": ("windows_sc",),
            },
            operation="remote_service_list",
            persist=(not from_oauth) and client_id == "owner",
        )
        caps = set(dev.detected_capabilities)
        if dev.detected_os == "windows":
            if "windows_sc" not in caps:
                raise PermissionError(f"Device {dev.device_id!r} lacks Windows sc.exe capability")
            res = self.ssh.run_command(dev, _WINDOWS_SC_LIST_CMD, timeout=10)
            out_clean = self._redactor.redact_text("\n".join(res["stdout"].splitlines()[:200]).strip())
            parsed = _parse_windows_services(out_clean) if res["exit_code"] == 0 else []
            status = "ok" if (res["exit_code"] == 0 and bool(out_clean)) else "unavailable"
        else:
            if "linux_systemctl" in caps:
                res = self.ssh.run_command(dev, _LINUX_SYSTEMCTL_LIST_CMD, timeout=10)
                mode = "systemctl"
            elif "linux_service" in caps:
                res = self.ssh.run_command(dev, _LINUX_SERVICE_LIST_CMD, timeout=10)
                mode = "service"
            else:
                raise PermissionError(f"Device {dev.device_id!r} lacks Linux service list capability")
            out_clean = self._redactor.redact_text(res["stdout"].strip())
            parsed = _parse_linux_services(out_clean, mode=mode) if res["exit_code"] == 0 else []
            status = "ok" if (res["exit_code"] == 0 and bool(out_clean)) else "unavailable"
        return {
            "device_id": dev.device_id,
            "os": dev.detected_os,
            "status": status,
            "exit_code": res["exit_code"],
            "services_output": out_clean,
            "services": parsed,
        }

    def remote_service_action(
        self,
        device_id: str,
        service_name: str,
        action: str,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        from_oauth: bool = False,
    ) -> dict[str, Any]:
        if action not in ("start", "stop"):
            raise ValueError(f"Unsupported service action: {action!r}")
        dev, eff_profile = self._authorize(
            device_id,
            client_id=client_id,
            client_profile=client_profile,
            need_permission="service_control",
            from_oauth=from_oauth,
            tool_name=f"remote_service_{action}",
        )
        svc = validate_service_name(service_name)
        is_owner = (not from_oauth) and client_id == "owner"
        if not is_owner and eff_profile != "full":
            if not dev.allowed_services or svc not in dev.allowed_services:
                raise PermissionError(f"Service {svc!r} is not in allowed_services allowlist")
        dev = self._resolve_device_platform(
            dev,
            required_by_os={
                "linux": ("linux_systemctl", "linux_service"),
                "windows": ("windows_sc",),
            },
            operation=f"remote_service_{action}",
            persist=(not from_oauth) and client_id == "owner",
        )
        caps = set(dev.detected_capabilities)
        # Never elevate via sudo or UAC automatically; invoke direct service manager with explicit user rights.
        if dev.detected_os == "windows":
            if "windows_sc" not in caps:
                raise PermissionError(f"Device {dev.device_id!r} lacks Windows sc.exe service control capability")
            if not _WIN_SVC_NAME_RE.match(svc):
                raise ValueError(f"Invalid Windows service name: {service_name!r}")
            cmd = f"sc.exe {action} {svc}"
        else:
            if "linux_systemctl" in caps:
                cmd = f"systemctl {action} {svc}"
            elif "linux_service" in caps:
                cmd = f"service {svc} {action}"
            else:
                raise PermissionError(f"Device {dev.device_id!r} lacks Linux service control capability")
        res = self.ssh.run_command(dev, cmd, timeout=15)
        self._log(dev.device_id, f"[service] os={dev.detected_os} {action} {svc} exit={res['exit_code']}")
        return {
            "device_id": dev.device_id,
            "os": dev.detected_os,
            "service": svc,
            "action": action,
            "exit_code": res["exit_code"],
            "output": self._redactor.redact_text((res["stdout"] + "\n" + res["stderr"]).strip()),
        }

    def close(self) -> None:
        with self._lock:
            self._jobs.clear()
