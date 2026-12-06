"""Persistent extension registry, trusted Ed25519 keys, per-extension data & logs, and SecretStore adapter."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from app.core.atomic_io import cross_process_lock
from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.paths import resource_dir, user_data_dir
from backend.extensions.models import InstalledExtension, validate_extension_id

_MAX_LOG_BYTES = 256 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class ExtensionConfigConflictError(RuntimeError):
    """Raised when extension registry or trusted keys changed concurrently on disk."""


class ExtensionTrustStoreError(PermissionError, RuntimeError):
    """Raised when trusted_keys.json is corrupt, unreadable, or unsupported (fail-closed)."""


def _loads_json_rejecting_duplicates(text: str) -> Any:
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON key: {key}")
            obj[key] = value
        return obj

    return json.loads(text, object_pairs_hook=reject_duplicate_keys)


def official_extensions_dir() -> Path:
    """Locate bundled official extensions directory in dev and frozen PyInstaller builds."""
    bundled = resource_dir() / "extensions_official"
    if bundled.is_dir():
        return bundled
    return Path(__file__).resolve().parents[2] / "extensions_official"


class ExtensionStore:
    """Atomic JSON store for installed extensions, trusted keys, backups, data, and logs."""

    def __init__(
        self,
        base_dir: Path | None = None,
        *,
        secret_store: SecretStore | None = None,
    ) -> None:
        from app.core.atomic_io import try_init_private_dir

        self.base_dir = Path(base_dir) if base_dir is not None else (user_data_dir() / "extensions")
        try_init_private_dir(self.base_dir)
        self.installed_root = self.base_dir / "installed"
        self.backups_root = self.base_dir / "backups"
        self.data_root = self.base_dir / "data"
        self.logs_root = self.base_dir / "logs"
        for folder in (self.installed_root, self.backups_root, self.data_root, self.logs_root):
            try:
                folder.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
        self.registry_path = self.base_dir / "registry.json"
        self.trusted_keys_path = self.base_dir / "trusted_keys.json"
        self._registry_lock_path = self.base_dir / ".registry.lock"
        self._keys_lock_path = self.base_dir / ".trusted_keys.lock"
        self._secrets = secret_store
        self._lock = threading.RLock()
        self._secret_fp_cache: dict[tuple[str, tuple[str, ...]], tuple[Any, str]] = {}
        self._last_loaded_stamp: str | None = None
        self._last_keys_stamp: str | None = None
        self.last_load_error: str | None = None
        self.last_keys_error: str | None = None

    def lock(self, timeout: float = 10.0):
        """Return a thread-reentrant cross-process lock covering extension registry writes.

        Lock acquisition order across ExtensionStore/ExtensionManager (outer -> inner):
        1. `ExtensionStore.lock()` (`.registry.lock`)
        2. `ExtensionManager._lock`
        3. `ExtensionStore.keys_lock()` (`.trusted_keys.lock`)
        4. `ExtensionStore._lock` (leaf lock only)
        """
        return cross_process_lock(self._registry_lock_path, timeout=timeout)

    def keys_lock(self, timeout: float = 10.0):
        """Return a thread-reentrant cross-process lock covering trusted/revoked keys."""
        return cross_process_lock(self._keys_lock_path, timeout=timeout)

    def _atomic_write_json(self, path: Path, payload: dict[str, Any]) -> None:
        from app.core.atomic_io import atomic_write_json

        atomic_write_json(path, payload, indent=2, restrict_acl=True)

    @staticmethod
    def _file_stamp_unlocked(path: Path) -> str:
        if not path.is_file():
            return "__missing__"
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _registry_stamp_unlocked(self) -> str:
        return self._file_stamp_unlocked(self.registry_path)

    def registry_stamp(self) -> str:
        """Compute deterministic stamp of raw `registry.json` bytes under cross-process lock."""
        needs_lock = self._registry_lock_path.exists() or self.registry_path.exists()
        lock_ctx = self.lock() if needs_lock else nullcontext()
        with lock_ctx, self._lock:
            return self._registry_stamp_unlocked()

    def _needs_keys_lock(self) -> bool:
        try:
            if self._keys_lock_path.exists():
                return True
        except OSError:
            return True
        try:
            self.trusted_keys_path.lstat()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def _trusted_keys_stamp_unlocked(self) -> str:
        try:
            st = self.trusted_keys_path.lstat()
        except FileNotFoundError:
            return "__missing__"
        except OSError as exc:
            self.last_keys_error = f"Failed to stat trusted_keys.json: {exc}"
            raise ExtensionTrustStoreError(self.last_keys_error) from exc
        if stat.S_ISLNK(st.st_mode) or (
            getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            self.last_keys_error = "Refusing symlink/reparse point at trusted_keys.json"
            raise ExtensionTrustStoreError(self.last_keys_error)
        if not stat.S_ISREG(st.st_mode):
            self.last_keys_error = "Malformed trusted_keys.json: path is not a regular file"
            raise ExtensionTrustStoreError(self.last_keys_error)
        try:
            return hashlib.sha256(self.trusted_keys_path.read_bytes()).hexdigest()
        except OSError as exc:
            self.last_keys_error = f"Failed to read trusted_keys.json: {exc}"
            raise ExtensionTrustStoreError(self.last_keys_error) from exc

    def trusted_keys_stamp(self) -> str:
        """Compute deterministic stamp of raw `trusted_keys.json` bytes under cross-process lock."""
        lock_ctx = self.keys_lock() if self._needs_keys_lock() else nullcontext()
        with lock_ctx, self._lock:
            return self._trusted_keys_stamp_unlocked()

    def _load_json_strict(self, path: Path, default: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        if not path.is_file():
            return dict(default), None
        try:
            obj = _loads_json_rejecting_duplicates(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return dict(default), f"Failed to parse {path.name}: {exc}"
        if not isinstance(obj, dict):
            return dict(default), f"Malformed {path.name}: expected JSON object"
        return obj, None

    def _load_json(self, path: Path, default: dict[str, Any]) -> dict[str, Any]:
        obj, _err = self._load_json_strict(path, default)
        return obj

    def _assert_writable_unlocked(
        self,
        expected_stamp: str | None = None,
        *,
        check_loaded_stamp: bool = False,
    ) -> int:
        cur_stamp = self._registry_stamp_unlocked()
        if expected_stamp is not None and cur_stamp != expected_stamp:
            raise ExtensionConfigConflictError(
                "Extension registry changed concurrently; reload before saving"
            )
        if check_loaded_stamp and self._last_loaded_stamp is not None and cur_stamp != self._last_loaded_stamp:
            raise ExtensionConfigConflictError(
                "Extension registry changed on disk since it was loaded; reload before saving"
            )
        if not self.registry_path.is_file():
            self.last_load_error = None
            return 0
        raw, err = self._load_json_strict(self.registry_path, {"version": 1, "extensions": {}})
        if err:
            self.last_load_error = err
            raise RuntimeError(f"Refusing write to corrupt extension registry: {err}")
        raw_ver = raw.get("version")
        if raw_ver is not None and (isinstance(raw_ver, bool) or raw_ver != 1):
            self.last_load_error = f"Unsupported registry.json version: {raw_ver!r}"
            raise RuntimeError(f"Refusing write to corrupt extension registry: {self.last_load_error}")
        items = raw.get("extensions")
        if items is not None and not isinstance(items, dict):
            self.last_load_error = "Malformed registry.json: 'extensions' must be an object"
            raise RuntimeError(self.last_load_error)
        if isinstance(items, dict):
            for ext_id, rec in items.items():
                if not isinstance(rec, dict):
                    self.last_load_error = f"Corrupt extension record for {ext_id!r}"
                    raise RuntimeError(self.last_load_error)
                try:
                    ext = InstalledExtension.from_dict(rec)
                except (ValueError, TypeError) as exc:
                    self.last_load_error = f"Corrupt extension record for {ext_id!r}: {exc}"
                    raise RuntimeError(self.last_load_error) from exc
                if ext.manifest.id != ext_id:
                    self.last_load_error = (
                        f"Mismatched extension id {ext.manifest.id!r} for registry key {ext_id!r}"
                    )
                    raise RuntimeError(self.last_load_error)
        raw_rev = raw.get("revision")
        return raw_rev if type(raw_rev) is int and raw_rev >= 0 else 0

    def assert_writable(self, *, expected_stamp: str | None = None) -> None:
        """Verify registry integrity and revision stamp under cross-process lock."""
        with self.lock(), self._lock:
            self._assert_writable_unlocked(expected_stamp=expected_stamp)

    def _load_all_unlocked(self, *, strict: bool = False) -> tuple[dict[str, InstalledExtension], bool, bool]:
        self.last_load_error = None
        raw, err = self._load_json_strict(self.registry_path, {"version": 1, "extensions": {}})
        if err:
            self.last_load_error = err
            if strict:
                raise RuntimeError(err)
            return {}, False, True
        raw_ver = raw.get("version")
        if raw_ver is not None and (isinstance(raw_ver, bool) or raw_ver != 1):
            self.last_load_error = f"Unsupported registry.json version: {raw_ver!r}"
            if strict:
                raise RuntimeError(self.last_load_error)
            return {}, False, True
        items = raw.get("extensions")
        if items is None:
            items = {}
        if not isinstance(items, dict):
            self.last_load_error = "Malformed registry.json: 'extensions' must be an object"
            if strict:
                raise RuntimeError(self.last_load_error)
            return {}, False, True
        out: dict[str, InstalledExtension] = {}
        migrated = False
        corrupt_ids: list[str] = []
        for ext_id, rec in items.items():
            if not isinstance(rec, dict):
                corrupt_ids.append(str(ext_id))
                continue
            try:
                ext = InstalledExtension.from_dict(rec)
                if ext.manifest.id != ext_id:
                    corrupt_ids.append(str(ext_id))
                    continue
                if ext.migrated_from_legacy:
                    migrated = True
                    ext.migrated_from_legacy = False
                out[ext.manifest.id] = ext
            except (ValueError, TypeError):
                corrupt_ids.append(str(ext_id))
        if corrupt_ids:
            self.last_load_error = f"Corrupt extension entries: {', '.join(sorted(corrupt_ids))}"
            if strict:
                raise RuntimeError(self.last_load_error)
        return out, migrated, bool(corrupt_ids)

    def _save_all_unlocked(
        self,
        extensions: dict[str, InstalledExtension],
        *,
        expected_stamp: str | None = None,
        check_loaded_stamp: bool = False,
    ) -> None:
        prev_rev = self._assert_writable_unlocked(
            expected_stamp=expected_stamp,
            check_loaded_stamp=check_loaded_stamp,
        )
        payload = {
            "version": 1,
            "revision": prev_rev + 1,
            "extensions": {k: v.to_dict() for k, v in sorted(extensions.items())},
        }
        self._atomic_write_json(self.registry_path, payload)
        self.last_load_error = None
        self._last_loaded_stamp = self._registry_stamp_unlocked()

    def load_all(self, *, strict: bool = False) -> dict[str, InstalledExtension]:
        needs_lock = self._registry_lock_path.exists() or self.registry_path.exists()
        lock_ctx = self.lock() if needs_lock else nullcontext()
        with lock_ctx, self._lock:
            before_stamp = self._registry_stamp_unlocked()
            out, migrated, has_corrupt = self._load_all_unlocked(strict=strict)
            if migrated and out and not has_corrupt and self.registry_path.is_file():
                try:
                    self._save_all_unlocked(out, expected_stamp=before_stamp)
                except (OSError, RuntimeError):
                    pass
            if not has_corrupt and self.last_load_error is None:
                self._last_loaded_stamp = self._registry_stamp_unlocked()
            return out

    def save_all(
        self,
        extensions: dict[str, InstalledExtension],
        *,
        expected_stamp: str | None = None,
    ) -> None:
        with self.lock(), self._lock:
            self._save_all_unlocked(
                extensions,
                expected_stamp=expected_stamp,
                check_loaded_stamp=(expected_stamp is None),
            )

    def get(self, ext_id: str, *, strict: bool = False) -> InstalledExtension | None:
        return self.load_all(strict=strict).get(validate_extension_id(ext_id))

    def upsert(
        self,
        ext: InstalledExtension,
        *,
        expected_stamp: str | None = None,
    ) -> None:
        with self.lock(), self._lock:
            self._assert_writable_unlocked(expected_stamp=expected_stamp)
            fresh_stamp = self._registry_stamp_unlocked()
            all_ext, _migrated, _corrupt = self._load_all_unlocked(strict=True)
            all_ext[ext.manifest.id] = ext
            self._save_all_unlocked(all_ext, expected_stamp=fresh_stamp)

    def remove(
        self,
        ext_id: str,
        *,
        expected_stamp: str | None = None,
    ) -> InstalledExtension | None:
        clean = validate_extension_id(ext_id)
        with self.lock(), self._lock:
            self._assert_writable_unlocked(expected_stamp=expected_stamp)
            fresh_stamp = self._registry_stamp_unlocked()
            all_ext, _migrated, _corrupt = self._load_all_unlocked(strict=True)
            removed = all_ext.pop(clean, None)
            if removed is not None:
                self._save_all_unlocked(all_ext, expected_stamp=fresh_stamp)
            else:
                self._last_loaded_stamp = fresh_stamp
            return removed

    def _fail_trusted_keys(self, message: str) -> ExtensionTrustStoreError:
        self.last_keys_error = message
        return ExtensionTrustStoreError(message)

    def _load_trusted_keys_doc_unlocked(
        self,
    ) -> tuple[dict[str, str], dict[str, dict[str, Any]], int, bool]:
        try:
            st = self.trusted_keys_path.lstat()
        except FileNotFoundError:
            self.last_keys_error = None
            return {}, {}, 0, False
        except OSError as exc:
            raise self._fail_trusted_keys(f"Failed to stat trusted_keys.json: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or (
            getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise self._fail_trusted_keys("Refusing symlink/reparse point at trusted_keys.json")
        if not stat.S_ISREG(st.st_mode):
            raise self._fail_trusted_keys("Malformed trusted_keys.json: path is not a regular file")
        try:
            raw_text = self.trusted_keys_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise self._fail_trusted_keys(f"Failed to read trusted_keys.json: {exc}") from exc
        try:
            raw = _loads_json_rejecting_duplicates(raw_text)
        except ValueError as exc:
            raise self._fail_trusted_keys(f"Failed to parse trusted_keys.json: {exc}") from exc
        if not isinstance(raw, dict):
            raise self._fail_trusted_keys("Malformed trusted_keys.json: expected JSON object")

        raw_ver = raw.get("version")
        if "version" not in raw or type(raw_ver) is not int or raw_ver != 1:
            raise self._fail_trusted_keys(f"Unsupported trusted_keys.json version: {raw_ver!r}")

        top_keys = set(raw.keys())
        is_legacy_v1 = top_keys == {"version", "keys"}
        is_current_v1 = top_keys == {"version", "revision", "keys", "revoked_keys"}
        if not is_legacy_v1 and not is_current_v1:
            raise self._fail_trusted_keys(
                "Malformed trusted_keys.json: invalid document schema"
            )

        raw_keys = raw.get("keys")
        if not isinstance(raw_keys, dict):
            raise self._fail_trusted_keys(
                "Malformed trusted_keys.json: 'keys' must be an object"
            )
        keys: dict[str, str] = {}
        for k, v in raw_keys.items():
            if not isinstance(k, str) or not isinstance(v, str) or not k.strip() or not v.strip():
                raise self._fail_trusted_keys("Malformed trusted_keys.json: invalid entry in 'keys'")
            clean_k = k.strip()
            if clean_k in keys:
                raise self._fail_trusted_keys(
                    f"Malformed trusted_keys.json: duplicate key id {clean_k!r} in 'keys'"
                )
            keys[clean_k] = v.strip()

        if is_legacy_v1:
            self.last_keys_error = None
            return keys, {}, 0, True

        raw_revision = raw.get("revision")
        if type(raw_revision) is not int or raw_revision < 1:
            raise self._fail_trusted_keys(f"Malformed trusted_keys.json revision: {raw_revision!r}")
        raw_rev = raw.get("revoked_keys")
        if not isinstance(raw_rev, dict):
            raise self._fail_trusted_keys(
                "Malformed trusted_keys.json: 'revoked_keys' must be an object"
            )
        revoked: dict[str, dict[str, Any]] = {}
        for k, v in raw_rev.items():
            if not isinstance(k, str) or not k.strip():
                raise self._fail_trusted_keys("Malformed trusted_keys.json: invalid key id in 'revoked_keys'")
            clean_k = k.strip()
            if clean_k in revoked:
                raise self._fail_trusted_keys(
                    f"Malformed trusted_keys.json: duplicate key id {clean_k!r} in 'revoked_keys'"
                )
            if isinstance(v, dict):
                revoked[clean_k] = dict(v)
            elif isinstance(v, str):
                revoked[clean_k] = {"revoked_at": 0.0, "reason": v}
            else:
                raise self._fail_trusted_keys(
                    f"Malformed trusted_keys.json: invalid revocation record for {clean_k!r}"
                )
        self.last_keys_error = None
        return keys, revoked, raw_revision, False

    def _migrate_legacy_trusted_keys_unlocked(
        self,
        keys: dict[str, str],
        revoked: dict[str, dict[str, Any]],
        *,
        before_stamp: str,
    ) -> None:
        if self._trusted_keys_stamp_unlocked() != before_stamp:
            return
        self._save_trusted_keys_doc_unlocked(keys, revoked, prev_revision=0)

    def _save_trusted_keys_doc_unlocked(
        self,
        keys: dict[str, str],
        revoked: dict[str, dict[str, Any]],
        *,
        prev_revision: int,
    ) -> None:
        self._atomic_write_json(
            self.trusted_keys_path,
            {
                "version": 1,
                "revision": prev_revision + 1,
                "keys": keys,
                "revoked_keys": revoked,
            },
        )
        self.last_keys_error = None
        self._last_keys_stamp = self._trusted_keys_stamp_unlocked()

    def key_trust_snapshot(self) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
        """Atomically read consistent `(trusted_keys, revoked_keys)` under `keys_lock()` -> `self._lock`."""
        with self.keys_lock(), self._lock:
            before_stamp = self._trusted_keys_stamp_unlocked()
            keys, revoked, _rev, migrated = self._load_trusted_keys_doc_unlocked()
            if migrated and self.trusted_keys_path.is_file():
                try:
                    self._migrate_legacy_trusted_keys_unlocked(
                        keys, revoked, before_stamp=before_stamp
                    )
                except OSError:
                    pass
            self._last_keys_stamp = self._trusted_keys_stamp_unlocked()
            return {k: v for k, v in keys.items() if k not in revoked}, revoked

    def trusted_keys(self) -> dict[str, str]:
        lock_ctx = self.keys_lock() if self._needs_keys_lock() else nullcontext()
        with lock_ctx, self._lock:
            before_stamp = self._trusted_keys_stamp_unlocked()
            keys, revoked, _rev, migrated = self._load_trusted_keys_doc_unlocked()
            if migrated and self.trusted_keys_path.is_file():
                try:
                    self._migrate_legacy_trusted_keys_unlocked(
                        keys, revoked, before_stamp=before_stamp
                    )
                except OSError:
                    pass
            self._last_keys_stamp = self._trusted_keys_stamp_unlocked()
            return {k: v for k, v in keys.items() if k not in revoked}

    def revoked_keys(self) -> dict[str, dict[str, Any]]:
        lock_ctx = self.keys_lock() if self._needs_keys_lock() else nullcontext()
        with lock_ctx, self._lock:
            before_stamp = self._trusted_keys_stamp_unlocked()
            keys, revoked, _rev, migrated = self._load_trusted_keys_doc_unlocked()
            if migrated and self.trusted_keys_path.is_file():
                try:
                    self._migrate_legacy_trusted_keys_unlocked(
                        keys, revoked, before_stamp=before_stamp
                    )
                except OSError:
                    pass
            self._last_keys_stamp = self._trusted_keys_stamp_unlocked()
            return revoked

    def is_key_revoked(self, key_id: str) -> bool:
        revoked = self.revoked_keys()
        clean_id = (key_id or "").strip()
        if not clean_id:
            return False
        return clean_id in revoked

    def add_trusted_key(
        self,
        key_id: str,
        public_key_b64: str,
        *,
        expected_stamp: str | None = None,
    ) -> None:
        clean_id = (key_id or "").strip()
        if not clean_id or not (public_key_b64 or "").strip():
            raise ValueError("key_id and public_key_b64 are required")
        with self.keys_lock(), self._lock:
            if expected_stamp is not None and self._trusted_keys_stamp_unlocked() != expected_stamp:
                raise ExtensionConfigConflictError("Trusted keys changed concurrently; reload before saving")
            keys, revoked, rev, _migrated = self._load_trusted_keys_doc_unlocked()
            if clean_id in revoked:
                raise PermissionError(f"Cannot trust revoked extension key: {clean_id!r}")
            keys[clean_id] = public_key_b64.strip()
            self._save_trusted_keys_doc_unlocked(keys, revoked, prev_revision=rev)

    def remove_trusted_key(
        self,
        key_id: str,
        *,
        expected_stamp: str | None = None,
    ) -> bool:
        with self.keys_lock(), self._lock:
            if expected_stamp is not None and self._trusted_keys_stamp_unlocked() != expected_stamp:
                raise ExtensionConfigConflictError("Trusted keys changed concurrently; reload before saving")
            keys, revoked, rev, _migrated = self._load_trusted_keys_doc_unlocked()
            if key_id not in keys:
                return False
            keys.pop(key_id, None)
            self._save_trusted_keys_doc_unlocked(keys, revoked, prev_revision=rev)
            return True

    def revoke_trusted_key(
        self,
        key_id: str,
        *,
        reason: str = "",
        expected_stamp: str | None = None,
    ) -> None:
        clean_id = (key_id or "").strip()
        if not clean_id:
            raise ValueError("key_id is required")
        with self.keys_lock(), self._lock:
            if expected_stamp is not None and self._trusted_keys_stamp_unlocked() != expected_stamp:
                raise ExtensionConfigConflictError("Trusted keys changed concurrently; reload before saving")
            keys, revoked, rev, _migrated = self._load_trusted_keys_doc_unlocked()
            keys.pop(clean_id, None)
            revoked[clean_id] = {
                "revoked_at": time.time(),
                "reason": (reason or "").strip() or "Revoked by owner",
            }
            self._save_trusted_keys_doc_unlocked(keys, revoked, prev_revision=rev)

    def version_dir(self, ext_id: str, version: str) -> Path:
        return self.installed_root / validate_extension_id(ext_id) / version

    def backup_dir(self, ext_id: str, version: str) -> Path:
        return self.backups_root / validate_extension_id(ext_id) / version

    def data_dir(self, ext_id: str) -> Path:
        d = self.data_root / validate_extension_id(ext_id)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def log_path(self, ext_id: str) -> Path:
        return self.logs_root / f"{validate_extension_id(ext_id)}.log"

    def append_log(self, ext_id: str, line: str, *, redactor: SecretRedactor | None = None) -> None:
        clean = redactor.redact_text(line) if redactor is not None else line
        path = self.log_path(ext_id)
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.is_file() and path.stat().st_size > _MAX_LOG_BYTES:
                tail = path.read_text(encoding="utf-8", errors="replace").splitlines()[-300:]
                path.write_text("\n".join(tail) + "\n", encoding="utf-8")
            with path.open("a", encoding="utf-8") as fh:
                fh.write(clean.rstrip("\r\n") + "\n")

    def read_logs(self, ext_id: str, *, tail: int = 100) -> list[str]:
        path = self.log_path(ext_id)
        if not path.is_file():
            return []
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[-max(1, min(tail, 500)):]

    def _secret_store(self) -> SecretStore:
        if self._secrets is None:
            secrets_env = os.environ.get("MCP_SECRETS_DIR")
            self._secrets = SecretStore(Path(secrets_env)) if secrets_env else SecretStore(self.base_dir.parent / "secrets")
        return self._secrets

    @staticmethod
    def _secret_key(ext_id: str, key: str) -> str:
        return f"{validate_extension_id(ext_id)}__{key.strip()}"

    def set_secret(self, ext_id: str, key: str, value: str) -> str:
        clean_key = self._secret_key(ext_id, key)
        with self._lock:
            self._secret_store().set_secret("extensions", clean_key, value)
            self._secret_fp_cache.clear()
        return SecretStore.secret_ref("extensions", clean_key)

    def delete_secret(self, ext_id: str, key: str) -> bool:
        clean_key = self._secret_key(ext_id, key)
        with self._lock:
            removed = self._secret_store().delete_secret("extensions", clean_key)
            self._secret_fp_cache.clear()
        return removed

    def configured_secret_keys(self, ext_id: str, keys: tuple[str, ...]) -> tuple[str, ...]:
        """Return only declared key names that currently have a non-empty stored secret."""
        if not keys:
            return ()
        with self._lock:
            store = self._secret_store()
            out: list[str] = []
            for k in keys:
                if store.get_secret("extensions", self._secret_key(ext_id, k)):
                    out.append(k)
            return tuple(out)

    def declared_secrets_fingerprint(self, ext_id: str, keys: tuple[str, ...]) -> str:
        """Return a non-secret SHA-256 fingerprint of declared secrets for worker lifecycle checks."""
        if not keys:
            return ""
        with self._lock:
            store = self._secret_store()
            cache_key = (validate_extension_id(ext_id), tuple(keys))
            use_credman = bool(getattr(store, "_use_credman", False))
            vault_stamp: Any = None
            if not use_credman:
                key_path = getattr(store, "_key_path", None)
                vault_path = getattr(store, "_vault_path", None)
                if isinstance(vault_path, Path) and isinstance(key_path, Path):
                    try:
                        vault_stamp = (
                            hashlib.sha256(vault_path.read_bytes()).digest()
                            if vault_path.exists()
                            else None,
                            hashlib.sha256(key_path.read_bytes()).digest()
                            if key_path.exists()
                            else None,
                        )
                        cached = self._secret_fp_cache.get(cache_key)
                        if cached is not None and cached[0] == vault_stamp:
                            return cached[1]
                    except OSError:
                        vault_stamp = None
            secrets = self.get_declared_secrets(ext_id, keys)
            digest = hashlib.sha256(
                json.dumps(sorted(secrets.items()), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if not use_credman and vault_stamp is not None:
                self._secret_fp_cache[cache_key] = (vault_stamp, digest)
            return digest

    def get_declared_secrets(self, ext_id: str, keys: tuple[str, ...]) -> dict[str, str]:
        if not keys:
            return {}
        store = self._secret_store()
        out: dict[str, str] = {}
        for k in keys:
            val = store.get_secret("extensions", self._secret_key(ext_id, k))
            if val:
                out[k] = val
        return out

    def collect_secret_values(self) -> list[str]:
        vals: list[str] = []
        store = self._secret_store()
        for ext in self.load_all().values():
            for key in ext.manifest.secret_keys:
                secret = store.get_secret("extensions", self._secret_key(ext.manifest.id, key))
                if secret:
                    vals.append(secret)
        return vals

    def copy_tree_clean(self, src: Path, dst: Path) -> None:
        from app.core.atomic_io import is_reparse_or_symlink

        if is_reparse_or_symlink(src) or is_reparse_or_symlink(dst):
            raise ValueError(f"Symlink/reparse path prohibited in extension copy: {dst}")
        for item in src.rglob("*"):
            if item.is_symlink() or is_reparse_or_symlink(item):
                raise ValueError(f"Symlink/reparse file prohibited in extension tree: {item}")
        if dst.exists():
            shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(
            src,
            dst,
            symlinks=False,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"),
        )


def runtime_entrypoint_prefix(entrypoint: Path) -> list[str]:
    """Return command vector to run an extension script in dev or frozen executable."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--run-extension", str(entrypoint)]
    return [sys.executable, "-u", str(entrypoint)]
