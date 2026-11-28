"""Three owner-selected execution profiles for OAuth MCP clients.

safe: no command/SSH tools (fail-closed fallback for unapproved/corrupt/emergency-stop).
allowlist (default): Windows command lines and SSH host+commands must match exact owner
                     entries (global or per-client); no per-call confirmation.
full: approved OAuth clients can run Windows shell/SSH commands immediately.

Supports per-client allowlist overrides, time-bounded temporary grants, and
emergency-stop fail-closed enforcement. No remote admin route can mutate permissions.
"""
from __future__ import annotations

import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Literal

if __package__:
    from .oauth_store import OAuthStore
else:
    from oauth_store import OAuthStore  # type: ignore[no-redef]

ActionKind = Literal["windows", "ssh"]
PROFILE_SAFE = "safe"
PROFILE_ALLOWLIST = "allowlist"
PROFILE_FULL = "full"
DEFAULT_PROFILE = PROFILE_ALLOWLIST
DEFAULT_POLICY_ISSUER = "__default__"
PROFILES = frozenset({PROFILE_SAFE, PROFILE_ALLOWLIST, PROFILE_FULL})
_PROFILE_RANK = {PROFILE_SAFE: 0, PROFILE_ALLOWLIST: 1, PROFILE_FULL: 2}
MAX_RULES = 24
MAX_RULE_SIZE = 512
MAX_FULL_COMMAND_SIZE = 65536  # transport/resource bound, not a command allowlist
DEFAULT_WINDOWS_ALLOWLIST = ("ls", "pwd", "dir", "echo", "whoami", "ipconfig", "systeminfo")
_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,251}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _normalize_tool_list(items: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    out: list[str] = []
    for raw in items:
        if not isinstance(raw, str):
            raise ValueError("Invalid tool name")
        for part in re.split(r"[\s,]+", raw.strip()):
            clean = part.strip()
            if not clean:
                continue
            if not _TOOL_NAME_RE.fullmatch(clean):
                raise ValueError(f"Invalid tool name: {clean!r}")
            if clean not in out:
                out.append(clean)
            if len(out) > 128:
                raise ValueError("Too many tool restriction entries")
    return tuple(out)


def _parse_rules(text: str, *, host: bool = False) -> tuple[str, ...]:
    """Exact, per-line entries only. No wildcard host or command grants."""
    if not isinstance(text, str) or len(text) > MAX_RULES * MAX_RULE_SIZE:
        raise ValueError("Invalid allowlist")
    rules: list[str] = []
    for line in text.splitlines():
        rule = line.strip()
        if not rule:
            continue
        if len(rule) > MAX_RULE_SIZE or any(ch in rule for ch in ("\x00", "\r", "\t")):
            raise ValueError("Invalid allowlist entry")
        if "*" in rule or "?" in rule:
            raise ValueError("Wildcards are forbidden in allowlist")
        if host and not _SSH_HOST_RE.fullmatch(rule):
            raise ValueError("SSH hosts must be exact hostnames or aliases")
        if rule not in rules:
            rules.append(rule)
        if len(rules) > MAX_RULES:
            raise ValueError("Too many allowlist entries")
    return tuple(rules)


def windows_whitelisted(command: str, entries: tuple[str, ...]) -> bool:
    """Exact lines, plus pure (non-shell) echo with arbitrary literal text."""
    normalized = command.strip()
    if normalized in entries:
        return True
    return "echo" in entries and normalized.lower().startswith("echo ") and len(normalized) <= MAX_RULE_SIZE


class ExecutionApprovals:
    """Encrypted SQLite execution policy, per-client allowlists, and temporary grants."""

    def __init__(
        self,
        store: OAuthStore,
        *,
        default_profile: str | None = None,
        read_only: bool = False,
    ) -> None:
        self.store = store
        self._read_only = bool(read_only or getattr(store, "_read_only", False))
        self._default_profile_hint = (
            default_profile if (default_profile is None or default_profile in PROFILES) else PROFILE_SAFE
        )
        if self._read_only:
            return
        with store._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS exec_policy(
                    issuer TEXT PRIMARY KEY,
                    encrypted BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS exec_client_profiles(
                    issuer TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    encrypted BLOB NOT NULL,
                    PRIMARY KEY(issuer,client_id)
                );
                CREATE TABLE IF NOT EXISTS exec_client_policies(
                    issuer TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    encrypted BLOB NOT NULL,
                    PRIMARY KEY(issuer,client_id)
                );
                DROP TABLE IF EXISTS exec_grants;
            """)
            template = self._load_template_from_db(db)
            if default_profile is not None:
                initial_profile = default_profile if default_profile in PROFILES else PROFILE_SAFE
            elif template is not None:
                initial_profile = template["profile"]
            else:
                initial_profile = DEFAULT_PROFILE
            initial_windows = list(template["windows"]) if template is not None else list(DEFAULT_WINDOWS_ALLOWLIST)
            initial_hosts = list(template["hosts"]) if template is not None else []
            initial_ssh = list(template["ssh_commands"]) if template is not None else []
            db.execute(
                "INSERT OR IGNORE INTO exec_policy(issuer, encrypted) VALUES (?,?)",
                (
                    store.issuer,
                    store._encrypt({
                        "profile": initial_profile,
                        "windows": initial_windows,
                        "hosts": initial_hosts,
                        "ssh_commands": initial_ssh,
                    }),
                ),
            )
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='exec_requests'").fetchone():
                db.execute("DELETE FROM exec_requests WHERE issuer=?", (store.issuer,))

    def _assert_writable(self) -> None:
        if self._read_only:
            raise RuntimeError("ExecutionApprovals is opened in read-only mode")

    def _ro_unavailable(self) -> bool:
        return self._read_only and (
            getattr(self.store, "_db_missing", False)
            or bool(getattr(self.store, "_storage_error", ""))
            or getattr(self.store, "_cipher", None) is None
        )

    @staticmethod
    def _has_table(db: Any, table_name: str) -> bool:
        return bool(
            db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table_name,),
            ).fetchone()
        )

    def _load_template_from_db(self, db) -> dict | None:
        if self.store.issuer == DEFAULT_POLICY_ISSUER:
            return None
        row = db.execute(
            "SELECT encrypted FROM exec_policy WHERE issuer=?", (DEFAULT_POLICY_ISSUER,)
        ).fetchone()
        if not row:
            return None
        try:
            payload = self.store._decrypt(row[0])
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(payload, dict):
            return None
        prof = payload.get("profile")
        if prof not in PROFILES:
            prof = PROFILE_SAFE
        return {
            "profile": prof,
            "windows": tuple(payload.get("windows", DEFAULT_WINDOWS_ALLOWLIST)),
            "hosts": tuple(payload.get("hosts", ())),
            "ssh_commands": tuple(payload.get("ssh_commands", ())),
        }

    @classmethod
    def default_template(cls, store_path: Path, *, default_profile: str | None = None) -> ExecutionApprovals:
        """Return the issuer-independent template policy used before server start and to seed new issuers."""
        store = OAuthStore(store_path, DEFAULT_POLICY_ISSUER, DEFAULT_POLICY_ISSUER)
        return cls(store, default_profile=default_profile)

    @classmethod
    def save_default_template(cls, store_path: Path, *, profile: str) -> None:
        if profile not in PROFILES:
            raise ValueError("Unknown access scenario")
        tmpl = cls.default_template(store_path, default_profile=profile)
        tmpl.set_profile(profile)

    @classmethod
    def sync_default_profile(cls, store_path: Path, *, profile: str) -> None:
        """Update global default scenario across ``__default__`` and existing issuers without touching per-client overrides."""
        if profile not in PROFILES:
            raise ValueError("Unknown access scenario")
        tmpl = cls.default_template(store_path, default_profile=profile)
        tmpl.set_profile(profile)
        store = tmpl.store
        with store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT issuer, encrypted FROM exec_policy").fetchall()
            for issuer, enc in rows:
                if issuer == DEFAULT_POLICY_ISSUER:
                    continue
                try:
                    payload = store._decrypt(enc)
                except Exception:  # noqa: BLE001
                    continue
                if not isinstance(payload, dict):
                    continue
                payload["profile"] = profile
                db.execute(
                    "INSERT OR REPLACE INTO exec_policy(issuer, encrypted) VALUES (?,?)",
                    (issuer, store._encrypt(payload)),
                )

    @classmethod
    def sync_default_allowlist(
        cls, store_path: Path, *, windows: str, hosts: str, ssh_commands: str
    ) -> None:
        """Keep ``__default__`` allowlist template synchronized with owner edits."""
        tmpl = cls.default_template(store_path)
        tmpl.set_policy(windows=windows, hosts=hosts, ssh_commands=ssh_commands)

    def _default_hint_policy(self) -> dict[str, Any]:
        prof = self._default_profile_hint if self._default_profile_hint in PROFILES else PROFILE_SAFE
        wins = DEFAULT_WINDOWS_ALLOWLIST if prof != PROFILE_SAFE else ()
        return {"profile": prof, "windows": wins, "hosts": (), "ssh_commands": ()}

    def policy_with_status(self) -> tuple[dict[str, Any], bool]:
        """Return ``(effective_global_policy, is_corrupt)`` without writing to SQLite."""
        safe_fallback: dict[str, Any] = {"profile": PROFILE_SAFE, "windows": (), "hosts": (), "ssh_commands": ()}
        if self._ro_unavailable():
            return (safe_fallback, True) if getattr(self.store, "_storage_error", "") else (self._default_hint_policy(), False)
        row, tmpl, err = self._fetch_policy_row()
        if err:
            return safe_fallback, True
        if row is None:
            if tmpl is not None:
                prof = self._default_profile_hint if self._default_profile_hint in PROFILES else tmpl["profile"]
                return {**tmpl, "profile": prof}, False
            return self._default_hint_policy(), False
        return self._decode_policy_row(row[0], safe_fallback)

    def _fetch_policy_row(self) -> tuple[Any, dict[str, Any] | None, bool]:
        try:
            with self.store._db() as db:
                if not self._has_table(db, "exec_policy"):
                    return None, None, False
                row = db.execute("SELECT encrypted FROM exec_policy WHERE issuer=?", (self.store.issuer,)).fetchone()
                if not row and self.store.issuer != DEFAULT_POLICY_ISSUER:
                    return None, self._load_template_from_db(db), False
                return row, None, False
        except sqlite3.Error:
            return None, None, True

    def _decode_policy_row(self, encrypted: bytes, fallback: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        try:
            payload = self.store._decrypt(encrypted)
        except Exception:  # noqa: BLE001
            return fallback, True
        if not isinstance(payload, dict):
            return fallback, True
        profile = payload.get("profile", PROFILE_SAFE)
        return {
            "profile": profile if profile in PROFILES else PROFILE_SAFE,
            "windows": tuple(payload.get("windows", DEFAULT_WINDOWS_ALLOWLIST)),
            "hosts": tuple(payload.get("hosts", ())),
            "ssh_commands": tuple(payload.get("ssh_commands", ())),
        }, False

    def policy(self) -> dict:
        pol, _corrupt = self.policy_with_status()
        return pol

    def profile(self) -> str:
        return self.policy()["profile"]

    def emergency_stopped(self) -> bool:
        return bool(self.store.emergency_stop_state().get("active"))

    def _read_explicit_client_profile(self, client_id: str) -> tuple[str | None, bool]:
        if self._ro_unavailable():
            return None, False
        try:
            with self.store._db() as db:
                if not self._has_table(db, "exec_client_profiles"):
                    return None, False
                row = db.execute(
                    "SELECT encrypted FROM exec_client_profiles WHERE issuer=? AND client_id=?",
                    (self.store.issuer, client_id),
                ).fetchone()
        except sqlite3.Error:
            return None, True
        if not row:
            return None, False
        try:
            stored = self.store._decrypt(row[0]).get("profile")
            return (stored, False) if stored in PROFILES else (None, True)
        except Exception:  # noqa: BLE001
            return None, True

    def client_profile_details(self, client_id: str) -> dict[str, Any]:
        """Return global default, explicit override, temporary grant boost, and inheritance source."""
        default_prof = self.profile()
        if self.emergency_stopped():
            return self._fixed_profile_detail(default_prof, PROFILE_SAFE, "emergency_stop")
        if not self.client_approved(client_id):
            return self._fixed_profile_detail(default_prof, PROFILE_SAFE, "unapproved")
        explicit_prof, explicit_corrupt = self._read_explicit_client_profile(client_id)
        if explicit_corrupt:
            base, source = PROFILE_SAFE, "corrupt_fallback"
        elif explicit_prof is not None:
            base, source = explicit_prof, "custom_override"
        else:
            base, source = default_prof, "inherited_default"
        effective = base
        for grant in self.active_temporary_grants(client_id):
            gp = grant.get("profile")
            if gp in PROFILES and _PROFILE_RANK[gp] > _PROFILE_RANK[effective]:
                effective = gp
                source = "temporary_grant"
        return {
            "default_profile": default_prof,
            "explicit_profile": explicit_prof,
            "explicit_corrupt": explicit_corrupt,
            "effective_profile": effective,
            "source": source,
        }

    @staticmethod
    def _fixed_profile_detail(default_prof: str, effective: str, source: str) -> dict[str, Any]:
        return {
            "default_profile": default_prof,
            "explicit_profile": None,
            "explicit_corrupt": False,
            "effective_profile": effective,
            "source": source,
        }

    def profile_for(self, client_id: str) -> str:
        """Return effective profile for an approved client (emergency stop forces safe)."""
        return str(self.client_profile_details(client_id)["effective_profile"])

    def set_client_profile(self, client_id: str, profile: str) -> None:
        """Called exclusively from the local GUI, never an exposed MCP route."""
        self._assert_writable()
        if not isinstance(profile, str) or profile not in PROFILES:
            raise ValueError("Unknown access scenario")
        if not isinstance(client_id, str) or not client_id or client_id == "mcp-app-user":
            raise ValueError("Invalid OAuth client")
        with self.store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute(
                "SELECT 1 FROM clients WHERE issuer=? AND client_id=? AND approved_at IS NOT NULL",
                (self.store.issuer, client_id),
            ).fetchone():
                raise ValueError("Cannot assign access to unapproved or revoked client")
            db.execute(
                "INSERT OR REPLACE INTO exec_client_profiles (issuer,client_id,encrypted) VALUES (?,?,?)",
                (self.store.issuer, client_id, self.store._encrypt({"profile": profile})),
            )
            if profile == PROFILE_SAFE:
                db.execute(
                    "DELETE FROM exec_temp_grants WHERE issuer=? AND client_id=?",
                    (self.store.issuer, client_id),
                )

    def client_profiles(self) -> dict[str, str]:
        """Return mapping of client_id -> overridden profile for the active issuer."""
        if self._ro_unavailable():
            return {}
        out: dict[str, str] = {}
        try:
            with self.store._db() as db:
                if not self._has_table(db, "exec_client_profiles"):
                    return {}
                rows = db.execute(
                    "SELECT client_id, encrypted FROM exec_client_profiles WHERE issuer=?",
                    (self.store.issuer,),
                ).fetchall()
        except sqlite3.Error:
            return {}
        for row in rows:
            cid = str(row[0] or "")
            if not cid:
                continue
            try:
                stored = self.store._decrypt(row[1]).get("profile")
            except Exception:  # noqa: BLE001
                stored = PROFILE_SAFE
            out[cid] = stored if stored in PROFILES else PROFILE_SAFE
        return out

    def clear_client_profile(self, client_id: str) -> bool:
        """Remove any explicit per-client profile override so global default applies."""
        self._assert_writable()
        if not isinstance(client_id, str) or not client_id:
            return False
        with self.store._db() as db:
            cur = db.execute(
                "DELETE FROM exec_client_profiles WHERE issuer=? AND client_id=?",
                (self.store.issuer, client_id),
            )
            return cur.rowcount > 0

    def client_allowlist(self, client_id: str) -> dict | None:
        if self._ro_unavailable():
            return None
        try:
            with self.store._db() as db:
                if not self._has_table(db, "exec_client_allowlists"):
                    return None
                row = db.execute(
                    "SELECT encrypted FROM exec_client_allowlists WHERE issuer=? AND client_id=?",
                    (self.store.issuer, client_id),
                ).fetchone()
        except sqlite3.Error:
            return {"windows": (), "hosts": (), "ssh_commands": (), "corrupt": True}
        if not row:
            return None
        try:
            payload = self.store._decrypt(row[0])
            if not isinstance(payload, dict):
                return {"windows": (), "hosts": (), "ssh_commands": (), "corrupt": True}
            return {
                "windows": tuple(payload.get("windows", ())),
                "hosts": tuple(payload.get("hosts", ())),
                "ssh_commands": tuple(payload.get("ssh_commands", ())),
                "corrupt": False,
            }
        except Exception:  # noqa: BLE001
            # Fail closed on corrupted per-client allowlist instead of falling back to global allowlist.
            return {"windows": (), "hosts": (), "ssh_commands": (), "corrupt": True}

    def set_client_allowlist(
        self, client_id: str, *, windows: str, hosts: str, ssh_commands: str
    ) -> None:
        self._assert_writable()
        if not self.client_approved(client_id):
            raise ValueError("Cannot assign allowlist to unapproved or revoked client")
        payload = {
            "windows": _parse_rules(windows),
            "hosts": _parse_rules(hosts, host=True),
            "ssh_commands": _parse_rules(ssh_commands),
        }
        with self.store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT OR REPLACE INTO exec_client_allowlists (issuer,client_id,encrypted) VALUES (?,?,?)",
                (self.store.issuer, client_id, self.store._encrypt(payload)),
            )

    def clear_client_allowlist(self, client_id: str) -> bool:
        self._assert_writable()
        with self.store._db() as db:
            cur = db.execute(
                "DELETE FROM exec_client_allowlists WHERE issuer=? AND client_id=?",
                (self.store.issuer, client_id),
            )
            return cur.rowcount > 0

    def client_tool_policy(self, client_id: str) -> dict[str, tuple[str, ...]]:
        """Return per-client MCP tool restrictions (fail-closed on tampered ciphertext)."""
        if self._ro_unavailable():
            if getattr(self.store, "_storage_error", ""):
                return {"denied_tools": ("*",), "allowed_tools_only": ()}
            return {"denied_tools": (), "allowed_tools_only": ()}
        try:
            with self.store._db() as db:
                if not self._has_table(db, "exec_client_policies"):
                    return {"denied_tools": (), "allowed_tools_only": ()}
                row = db.execute(
                    "SELECT encrypted FROM exec_client_policies WHERE issuer=? AND client_id=?",
                    (self.store.issuer, client_id),
                ).fetchone()
        except sqlite3.Error:
            return {"denied_tools": ("*",), "allowed_tools_only": ()}
        if not row:
            return {"denied_tools": (), "allowed_tools_only": ()}
        try:
            payload = self.store._decrypt(row[0])
            if not isinstance(payload, dict):
                return {"denied_tools": ("*",), "allowed_tools_only": ()}
            denied = tuple(str(t) for t in payload.get("denied_tools", ()) if str(t).strip())
            only = tuple(str(t) for t in payload.get("allowed_tools_only", ()) if str(t).strip())
            return {"denied_tools": denied, "allowed_tools_only": only}
        except Exception:  # noqa: BLE001
            return {"denied_tools": ("*",), "allowed_tools_only": ()}

    def set_client_tool_policy(
        self,
        client_id: str,
        *,
        denied_tools: tuple[str, ...] | list[str] = (),
        allowed_tools_only: tuple[str, ...] | list[str] = (),
    ) -> None:
        self._assert_writable()
        if not self.client_approved(client_id):
            raise ValueError("Cannot assign tool policy to unapproved or revoked client")
        clean_denied = _normalize_tool_list(denied_tools)
        clean_only = _normalize_tool_list(allowed_tools_only)
        with self.store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if not clean_denied and not clean_only:
                db.execute(
                    "DELETE FROM exec_client_policies WHERE issuer=? AND client_id=?",
                    (self.store.issuer, client_id),
                )
                return
            payload = {
                "denied_tools": list(clean_denied),
                "allowed_tools_only": list(clean_only),
            }
            db.execute(
                "INSERT OR REPLACE INTO exec_client_policies (issuer,client_id,encrypted) VALUES (?,?,?)",
                (self.store.issuer, client_id, self.store._encrypt(payload)),
            )

    def clear_client_tool_policy(self, client_id: str) -> bool:
        self._assert_writable()
        with self.store._db() as db:
            cur = db.execute(
                "DELETE FROM exec_client_policies WHERE issuer=? AND client_id=?",
                (self.store.issuer, client_id),
            )
            return cur.rowcount > 0

    def has_client_overrides(self, client_id: str) -> bool:
        if not isinstance(client_id, str) or not client_id or self._ro_unavailable():
            return False
        try:
            with self.store._db() as db:
                for tbl in ("exec_client_profiles", "exec_client_allowlists", "exec_client_policies"):
                    if not self._has_table(db, tbl):
                        continue
                    if db.execute(
                        f"SELECT 1 FROM {tbl} WHERE issuer=? AND client_id=?",
                        (self.store.issuer, client_id),
                    ).fetchone():
                        return True
        except sqlite3.Error:
            return False
        return False

    def effective_policy_for(self, client_id: str) -> dict:
        base = self.policy()
        custom = self.client_allowlist(client_id)
        if custom is None:
            return {
                **base,
                "profile": self.profile_for(client_id),
            }
        return {
            "profile": self.profile_for(client_id),
            "windows": custom["windows"],
            "hosts": custom["hosts"],
            "ssh_commands": custom["ssh_commands"],
        }

    def grant_temporary_access(
        self,
        client_id: str,
        *,
        profile: str | None = None,
        tool_names: tuple[str, ...] = (),
        windows_commands: tuple[str, ...] = (),
        ssh_hosts: tuple[str, ...] = (),
        ssh_commands: tuple[str, ...] = (),
        ttl_seconds: int = 900,
        reason: str = "",
    ) -> str:
        """Issue an encrypted time-bounded grant for an approved OAuth client."""
        self._assert_writable()
        if not self.client_approved(client_id):
            raise ValueError("Cannot issue temporary grant to unapproved client")
        if profile is not None and profile not in PROFILES:
            raise ValueError("Invalid temporary grant profile")
        clean_tools = _normalize_tool_list(tool_names) if tool_names else ()
        ttl = max(1, min(int(ttl_seconds), 86400))
        grant_id = secrets.token_hex(8)
        now = int(time.time())
        expires_at = now + ttl
        payload = {
            "profile": profile,
            "tool_names": list(clean_tools),
            "windows_commands": list(_parse_rules("\n".join(windows_commands))),
            "ssh_hosts": list(_parse_rules("\n".join(ssh_hosts), host=True)),
            "ssh_commands": list(_parse_rules("\n".join(ssh_commands))),
            "reason": str(reason)[:200],
            "created_at": now,
            "expires_at": expires_at,
        }
        with self.store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO exec_temp_grants (grant_id,issuer,client_id,encrypted,expires_at) "
                "VALUES (?,?,?,?,?)",
                (grant_id, self.store.issuer, client_id, self.store._encrypt(payload), expires_at),
            )
        return grant_id

    def active_temporary_grants(self, client_id: str) -> list[dict]:
        if self._ro_unavailable():
            return []
        now = int(time.time())
        try:
            with self.store._db() as db:
                if not self._has_table(db, "exec_temp_grants"):
                    return []
                rows = db.execute(
                    "SELECT grant_id, encrypted, expires_at FROM exec_temp_grants "
                    "WHERE issuer=? AND client_id=? AND expires_at>=?",
                    (self.store.issuer, client_id, now),
                ).fetchall()
        except sqlite3.Error:
            return []
        grants: list[dict] = []
        for grant_id, enc, expires_at in rows:
            try:
                data = self.store._decrypt(enc)
                if not isinstance(data, dict):
                    continue
            except Exception:  # noqa: BLE001
                continue
            data["grant_id"] = grant_id
            data["expires_at"] = expires_at
            grants.append(data)
        return grants

    def _decode_grant_row(self, row: tuple[Any, ...], ts_now: int) -> dict[str, Any]:
        grant_id, cid, enc, expires_at = row
        exp = int(expires_at or 0)
        expired = exp < ts_now
        try:
            data = self.store._decrypt(enc)
            if not isinstance(data, dict):
                raise ValueError("Invalid grant payload")
            corrupt = False
        except Exception:  # noqa: BLE001
            data = {}
            corrupt = True
        prof = data.get("profile")
        return {
            "grant_id": str(grant_id),
            "client_id": str(cid),
            "profile": prof if prof in PROFILES else None,
            "tool_names": [str(t) for t in (data.get("tool_names") or ()) if str(t).strip()],
            "windows_commands": [str(c) for c in (data.get("windows_commands") or ()) if str(c).strip()],
            "ssh_hosts": [str(h) for h in (data.get("ssh_hosts") or ()) if str(h).strip()],
            "ssh_commands": [str(c) for c in (data.get("ssh_commands") or ()) if str(c).strip()],
            "reason": str(data.get("reason") or "")[:200],
            "created_at": data.get("created_at"),
            "expires_at": exp,
            "active": not expired and not corrupt,
            "expired": expired,
            "corrupt": corrupt,
        }

    def list_all_temporary_grants(
        self,
        *,
        include_expired: bool = False,
        now: int | None = None,
    ) -> list[dict[str, Any]]:
        """Read-only listing of temporary grants for the active issuer without mutating rows."""
        if self._ro_unavailable():
            return []
        ts_now = int(time.time()) if now is None else int(now)
        sql = "SELECT grant_id, client_id, encrypted, expires_at FROM exec_temp_grants WHERE issuer=?"
        args: list[Any] = [self.store.issuer]
        if not include_expired:
            sql += " AND expires_at>=?"
            args.append(ts_now)
        sql += " ORDER BY expires_at DESC"
        try:
            with self.store._db() as db:
                if not self._has_table(db, "exec_temp_grants"):
                    return []
                rows = db.execute(sql, tuple(args)).fetchall()
        except sqlite3.Error:
            return []
        return [self._decode_grant_row(row, ts_now) for row in rows]

    def revoke_temporary_grant(self, grant_id: str) -> bool:
        self._assert_writable()
        with self.store._db() as db:
            cur = db.execute(
                "DELETE FROM exec_temp_grants WHERE issuer=? AND grant_id=?",
                (self.store.issuer, grant_id),
            )
            return cur.rowcount > 0

    def revoke_client_temporary_grants(self, client_id: str) -> int:
        self._assert_writable()
        with self.store._db() as db:
            cur = db.execute(
                "DELETE FROM exec_temp_grants WHERE issuer=? AND client_id=?",
                (self.store.issuer, client_id),
            )
            return cur.rowcount

    def prune_expired_grants(self) -> int:
        self._assert_writable()
        with self.store._db() as db:
            cur = db.execute(
                "DELETE FROM exec_temp_grants WHERE issuer=? AND expires_at<?",
                (self.store.issuer, int(time.time())),
            )
            return cur.rowcount

    def _mutate_global_policy(self, mutator) -> None:  # noqa: ANN001
        self._assert_writable()
        with self.store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT encrypted FROM exec_policy WHERE issuer=?", (self.store.issuer,)
            ).fetchone()
            base: dict[str, Any] = {
                "profile": PROFILE_SAFE,
                "windows": list(DEFAULT_WINDOWS_ALLOWLIST),
                "hosts": [],
                "ssh_commands": [],
            }
            if row:
                try:
                    loaded = self.store._decrypt(row[0])
                    if isinstance(loaded, dict):
                        base = {
                            "profile": loaded.get("profile", PROFILE_SAFE)
                            if loaded.get("profile") in PROFILES
                            else PROFILE_SAFE,
                            "windows": list(loaded.get("windows", DEFAULT_WINDOWS_ALLOWLIST)),
                            "hosts": list(loaded.get("hosts", ())),
                            "ssh_commands": list(loaded.get("ssh_commands", ())),
                        }
                except Exception:  # noqa: BLE001
                    pass
            mutator(base)
            db.execute(
                "INSERT OR REPLACE INTO exec_policy(issuer,encrypted) VALUES (?,?)",
                (self.store.issuer, self.store._encrypt(base)),
            )
            if self._has_table(db, "exec_requests"):
                db.execute("DELETE FROM exec_requests WHERE issuer=?", (self.store.issuer,))

    def _save(self, policy: dict) -> None:
        self._assert_writable()
        with self.store._db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT OR REPLACE INTO exec_policy(issuer,encrypted) VALUES (?,?)",
                (self.store.issuer, self.store._encrypt(policy)),
            )
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='exec_requests'").fetchone():
                db.execute("DELETE FROM exec_requests WHERE issuer=?", (self.store.issuer,))

    def set_profile(self, profile: str) -> None:
        """Local GUI only. Full access requires an explicit UI warning."""
        if profile not in PROFILES:
            raise ValueError("Unknown access scenario")
        self._mutate_global_policy(lambda pol: pol.__setitem__("profile", profile))

    def set_policy(self, *, windows: str, hosts: str, ssh_commands: str) -> None:
        """Owner-edited exact allowlists; profile remains unchanged."""
        parsed_win = list(_parse_rules(windows))
        parsed_hosts = list(_parse_rules(hosts, host=True))
        parsed_ssh = list(_parse_rules(ssh_commands))

        def _apply(pol: dict[str, Any]) -> None:
            pol["windows"] = parsed_win
            pol["hosts"] = parsed_hosts
            pol["ssh_commands"] = parsed_ssh

        self._mutate_global_policy(_apply)

    def client_approved(self, client_id: str) -> bool:
        if not isinstance(client_id, str) or not client_id or client_id == "mcp-app-user":
            return False
        if self._ro_unavailable():
            return False
        try:
            with self.store._db() as db:
                if not self._has_table(db, "clients"):
                    return False
                return bool(
                    db.execute(
                        "SELECT 1 FROM clients WHERE issuer=? AND client_id=? AND approved_at IS NOT NULL",
                        (self.store.issuer, client_id),
                    ).fetchone()
                )
        except sqlite3.Error:
            return False

    def can_request(
        self,
        client_id: str,
        kind: ActionKind,
        *,
        command: str,
        host: str = "",
        user: str = "",
        port: int = 22,
        expected_profile: str | None = None,
    ) -> bool:
        if self.emergency_stopped():
            return False
        if kind not in ("windows", "ssh") or not self.client_approved(client_id):
            return False
        if (
            not isinstance(command, str)
            or not command.strip()
            or "\x00" in command
            or len(command) > MAX_FULL_COMMAND_SIZE
        ):
            return False
        if type(port) is not int or not (1 <= port <= 65535) or not isinstance(user, str):
            return False
        if len(user) > 64 or any(ch in user for ch in ("/", "\\", " ", "@", "\x00")):
            return False
        if kind == "windows" and (host or user):
            return False
        if kind == "ssh" and (not isinstance(host, str) or not _SSH_HOST_RE.fullmatch(host)):
            return False

        profile = self.profile_for(client_id)
        if expected_profile is not None and expected_profile != profile:
            return False

        # Temporary command grants can authorize a specific command even if base profile is safe/allowlist.
        if len(command) <= MAX_RULE_SIZE:
            for grant in self.active_temporary_grants(client_id):
                if kind == "windows" and windows_whitelisted(
                    command, tuple(grant.get("windows_commands", ()))
                ):
                    return True
                if (
                    kind == "ssh"
                    and host in tuple(grant.get("ssh_hosts", ()))
                    and command.strip() in tuple(grant.get("ssh_commands", ()))
                ):
                    return True

        if profile == PROFILE_SAFE:
            return False
        if profile == PROFILE_FULL:
            return True
        if len(command) > MAX_RULE_SIZE:
            return False
        policy = self.effective_policy_for(client_id)
        if kind == "windows":
            return windows_whitelisted(command, policy["windows"])
        return host in policy["hosts"] and command.strip() in policy["ssh_commands"]
