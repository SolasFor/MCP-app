"""Schema-versioned redacted configuration backup and atomic restore."""
from __future__ import annotations

import hashlib
import io
import json
import stat
import time
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from app import __version__
from app.core.atomic_io import atomic_write_bytes

BACKUP_SCHEMA_VERSION = 1
_BACKUP_TARGETS = (
    "settings.json",
    "gateway/servers.json",
    "servers/managed_servers.json",
    "workspaces/workspaces.json",
    "desktop/policy.json",
    "extensions/registry.json",
    "remote/devices.json",
    "automation/schedules.json",
)
_EXCLUDED_SEGMENTS = frozenset({"secrets", "oauth", "token.json", "secrets.key", "secrets.vault.enc"})
MAX_BACKUP_FILES = 100
MAX_BACKUP_BYTES = 20 * 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel(name: str) -> PurePosixPath:
    norm = name.replace("\\", "/")
    if not norm or "\x00" in norm or norm.startswith("/") or ":" in norm:
        raise ValueError(f"Unsafe archive path: {name!r}")
    p = PurePosixPath(norm)
    if p.is_absolute() or any(part in ("", ".", "..") for part in p.parts):
        raise ValueError(f"Traversal segment in archive: {name!r}")
    return p


class BackupManager:
    """Create and atomically restore non-secret configuration backups (DPAPI secrets excluded)."""

    @staticmethod
    def create_backup(config_root: Path, dest_zip: Path) -> dict[str, Any]:
        root = Path(config_root).resolve()
        files_map: dict[str, bytes] = {}
        digests: dict[str, str] = {}
        for rel in _BACKUP_TARGETS:
            src = (root / rel).resolve()
            if src.is_file() and src.is_relative_to(root):
                if any(part in _EXCLUDED_SEGMENTS for part in PurePosixPath(rel).parts):
                    continue
                raw = src.read_bytes()
                files_map[f"config/{rel}"] = raw
                digests[f"config/{rel}"] = _sha256_bytes(raw)

        manifest = {
            "schema_version": BACKUP_SCHEMA_VERSION,
            "app_version": __version__,
            "created_at": time.time(),
            "secrets_excluded": True,
            "dpapi_portability_notice": (
                "DPAPI-encrypted secrets and OAuth vaults are excluded by default and are not "
                "portable across Windows user accounts or different PCs."
            ),
            "checksums": digests,
        }
        dest = Path(dest_zip).resolve()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("backup_manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
            for rel_key, raw in sorted(files_map.items()):
                zf.writestr(rel_key, raw)
        atomic_write_bytes(dest, buf.getvalue(), restrict_acl=True)
        return {
            "path": str(dest),
            "file_count": len(files_map),
            "schema_version": BACKUP_SCHEMA_VERSION,
            "secrets_excluded": True,
        }

    @staticmethod
    def restore_backup(zip_path: Path, config_root: Path) -> dict[str, Any]:
        archive = Path(zip_path).resolve()
        if not archive.is_file():
            raise FileNotFoundError(f"Backup archive not found: {archive}")
        root = Path(config_root).resolve()
        root.mkdir(parents=True, exist_ok=True)

        members: dict[str, bytes] = {}
        total = 0
        with zipfile.ZipFile(archive, "r") as zf:
            infolist = [i for i in zf.infolist() if not i.is_dir()]
            if len(infolist) > MAX_BACKUP_FILES:
                raise ValueError("Backup archive exceeds max file count")
            for info in infolist:
                rel = _safe_rel(info.filename).as_posix()
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ValueError(f"Symlink entry prohibited in backup archive: {rel!r}")
                raw = zf.read(info.filename)
                total += len(raw)
                if total > MAX_BACKUP_BYTES:
                    raise ValueError("Backup archive exceeds max uncompressed size")
                members[rel] = raw

        if "backup_manifest.json" not in members:
            raise ValueError("Backup archive missing backup_manifest.json")
        manifest = json.loads(members["backup_manifest.json"].decode("utf-8"))
        if int(manifest.get("schema_version") or 0) != BACKUP_SCHEMA_VERSION:
            raise ValueError(f"Unsupported backup schema_version: {manifest.get('schema_version')!r}")
        checksums = manifest.get("checksums") or {}
        if not isinstance(checksums, dict):
            raise ValueError("Invalid backup manifest checksums")

        # Never allow backup restore to overwrite vault/secrets/oauth files
        for rel_path, expected_hex in checksums.items():
            norm_rel = _safe_rel(str(rel_path)).as_posix()
            if not norm_rel.startswith("config/") or any(p in _EXCLUDED_SEGMENTS for p in PurePosixPath(norm_rel).parts):
                raise PermissionError(f"Backup attempts to restore prohibited target: {norm_rel!r}")
            if norm_rel not in members:
                raise ValueError(f"Missing archived file declared in manifest: {norm_rel!r}")
            if _sha256_bytes(members[norm_rel]) != str(expected_hex):
                raise PermissionError(f"Checksum mismatch for backup file: {norm_rel!r}")

        # Pre-restore rollback snapshot
        pre_backup = root / ".pre_restore_backup.zip"
        BackupManager.create_backup(root, pre_backup)
        restored: list[str] = []
        try:
            for norm_rel in checksums:
                target_sub = norm_rel[len("config/"):]
                out = (root / target_sub).resolve()
                if not out.is_relative_to(root):
                    raise ValueError(f"Resolved restore path escapes config root: {target_sub!r}")
                atomic_write_bytes(out, members[norm_rel], restrict_acl=True)
                restored.append(target_sub)
        except Exception:
            # Attempt best-effort rollback from pre_restore_backup
            try:
                if pre_backup.is_file():
                    with zipfile.ZipFile(pre_backup, "r") as prev_zf:
                        for info in prev_zf.infolist():
                            if info.is_dir():
                                continue
                            rel = _safe_rel(info.filename).as_posix()
                            if not rel.startswith("config/"):
                                continue
                            sub = rel[len("config/"):]
                            out = (root / sub).resolve()
                            if not out.is_relative_to(root):
                                continue
                            atomic_write_bytes(out, prev_zf.read(info.filename), restrict_acl=True)
            except Exception:  # noqa: BLE001
                pass
            raise
        return {
            "restored_files": restored,
            "rollback_snapshot": str(pre_backup),
            "schema_version": BACKUP_SCHEMA_VERSION,
        }
