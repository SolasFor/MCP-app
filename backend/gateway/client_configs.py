"""Auto-detection and safe parsing of local AI client MCP configurations (JSON & TOML)."""
from __future__ import annotations

import hashlib
import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.gateway.models import (
    AUTH_BEARER,
    AUTH_HEADERS,
    AUTH_NONE,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    UpstreamServerProfile,
    normalize_server_id,
)
from backend.gateway.security import (
    DEDUP_DISTINCT,
    DEDUP_EXACT,
    DEDUP_ID_CONFLICT,
    DEDUP_POTENTIAL,
    classify_server_dedup,
    detect_untrusted_launcher,
    looks_like_secret_env_name,
    validate_upstream_url,
)
from backend.gateway.store import GatewayConfigStore


@dataclass(frozen=True)
class DetectedClientSource:
    client_key: str
    display_name_ru: str
    display_name_en: str
    config_path: Path | None
    exists: bool
    format: str  # json | toml | cloud_only
    note_ru: str = ""
    note_en: str = ""


@dataclass(frozen=True)
class ParsedImportCandidate:
    source_name: str
    profile: UpstreamServerProfile
    secret_env: dict[str, str] = field(default_factory=dict)
    bearer_token: str | None = None
    secret_headers: dict[str, str] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()
    duplicate_of: str | None = None
    dedup_kind: str = DEDUP_DISTINCT
    matched_server_id: str | None = None
    dedup_reason: str = ""
    validation_errors: tuple[str, ...] = ()


def detect_ai_client_configs(*, cwd: Path | None = None) -> list[DetectedClientSource]:
    """Locate real local configuration files for supported AI clients on this machine."""
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
    codex_home = Path(os.environ.get("CODEX_HOME") or (home / ".codex"))
    work_dir = cwd or Path.cwd()

    specs: list[tuple[str, str, str, Path | None, str, str, str]] = [
        (
            "claude_desktop",
            "Claude Desktop",
            "Claude Desktop",
            appdata / "Claude" / "claude_desktop_config.json",
            "json",
            "Файл конфигурации Claude Desktop.",
            "Claude Desktop local MCP configuration.",
        ),
        (
            "claude_code_user",
            "Claude Code (~/.claude.json)",
            "Claude Code (~/.claude.json)",
            home / ".claude.json",
            "json",
            "Пользовательская конфигурация Claude Code.",
            "Claude Code user configuration.",
        ),
        (
            "claude_code_project",
            "Claude Code (.mcp.json)",
            "Claude Code (.mcp.json)",
            work_dir / ".mcp.json",
            "json",
            "Проектный файл .mcp.json в текущем рабочем каталоге.",
            "Project-scoped .mcp.json in current working directory.",
        ),
        (
            "antigravity",
            "Antigravity",
            "Antigravity",
            home / ".gemini" / "config" / "mcp_config.json",
            "json",
            "Общая конфигурация MCP Antigravity.",
            "Antigravity shared user MCP configuration.",
        ),
        (
            "antigravity_legacy",
            "Antigravity (legacy)",
            "Antigravity (legacy)",
            home / ".gemini" / "antigravity" / "mcp_config.json",
            "json",
            "Конфигурация прежних версий Antigravity.",
            "Legacy Antigravity MCP configuration.",
        ),
        (
            "antigravity_project",
            "Antigravity (.agents)",
            "Antigravity (.agents)",
            work_dir / ".agents" / "mcp_config.json",
            "json",
            "Конфигурация MCP текущего проекта.",
            "MCP configuration of the current project.",
        ),
        (
            "gemini_cli",
            "Gemini CLI (~/.gemini/settings.json)",
            "Gemini CLI (~/.gemini/settings.json)",
            home / ".gemini" / "settings.json",
            "json",
            "Пользовательские настройки Gemini CLI (раздел mcpServers).",
            "Gemini CLI user settings (mcpServers section).",
        ),
        (
            "gemini_cli_project",
            "Gemini CLI (.gemini/settings.json)",
            "Gemini CLI (.gemini/settings.json)",
            work_dir / ".gemini" / "settings.json",
            "json",
            "Проектные настройки Gemini CLI (раздел mcpServers).",
            "Project-scoped Gemini CLI settings (mcpServers section).",
        ),
        (
            "cursor",
            "Cursor",
            "Cursor",
            home / ".cursor" / "mcp.json",
            "json",
            "Конфигурация MCP редактора Cursor.",
            "Cursor global MCP configuration.",
        ),
        (
            "vscode_mcp",
            "VS Code (mcp.json)",
            "VS Code (mcp.json)",
            appdata / "Code" / "User" / "mcp.json",
            "json",
            "Отдельный файл MCP-серверов VS Code.",
            "VS Code standalone MCP configuration.",
        ),
        (
            "vscode_settings",
            "VS Code (settings.json)",
            "VS Code (settings.json)",
            appdata / "Code" / "User" / "settings.json",
            "json",
            "Раздел mcp.servers внутри настроек VS Code.",
            "VS Code settings.json (mcp.servers section).",
        ),
        (
            "codex",
            "OpenAI Codex (config.toml)",
            "OpenAI Codex (config.toml)",
            codex_home / "config.toml",
            "toml",
            "TOML-конфигурация OpenAI Codex CLI / App.",
            "OpenAI Codex CLI / App TOML configuration.",
        ),
        (
            "codex_project",
            "OpenAI Codex (.codex/config.toml)",
            "OpenAI Codex (.codex/config.toml)",
            work_dir / ".codex" / "config.toml",
            "toml",
            "Проектная TOML-конфигурация OpenAI Codex.",
            "Project-scoped OpenAI Codex TOML configuration.",
        ),
        (
            "chatgpt_web",
            "ChatGPT Web",
            "ChatGPT Web",
            None,
            "cloud_only",
            "ChatGPT Web хранит коннекторы в облаке и не имеет локального конфиг-файла.",
            "ChatGPT Web stores connectors in the cloud and has no local config file.",
        ),
    ]
    out: list[DetectedClientSource] = []
    for key, ru_name, en_name, path, fmt, ru_note, en_note in specs:
        exists = bool(path is not None and path.is_file())
        out.append(
            DetectedClientSource(
                client_key=key,
                display_name_ru=ru_name,
                display_name_en=en_name,
                config_path=path,
                exists=exists,
                format=fmt,
                note_ru=ru_note,
                note_en=en_note,
            )
        )
    return out


def _extract_servers_mapping(data: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    for key in ("mcpServers", "servers", "mcp_servers"):
        if key in data:
            candidate = data.get(key)
            if isinstance(candidate, dict):
                return candidate, True
            raise ValueError(f"`{key}` must be an object/table.")
    mcp_section = data.get("mcp")
    if isinstance(mcp_section, dict) and "servers" in mcp_section:
        candidate = mcp_section.get("servers")
        if isinstance(candidate, dict):
            return candidate, True
        raise ValueError("`mcp.servers` must be an object/table.")
    return None, False


def _ephemeral_secret_tag(
    secret_env: dict[str, str],
    bearer_token: str | None,
    secret_headers: dict[str, str],
) -> str:
    if not secret_env and not bearer_token and not secret_headers:
        return ""
    payload = {
        "env": sorted(secret_env.items()),
        "bearer": bearer_token or "",
        "headers": sorted((k.lower(), v) for k, v in secret_headers.items()),
    }
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]


def _find_duplicate_server_id(
    profile: UpstreamServerProfile,
    existing: list[UpstreamServerProfile],
) -> str | None:
    res = classify_server_dedup(profile, existing)
    if res.kind in (DEDUP_EXACT, DEDUP_ID_CONFLICT):
        return res.matched_server_id
    return None


def _normalize_import_transport(raw_type: str, *, has_http_url: bool, has_url: bool) -> tuple[str, str | None]:
    clean = (raw_type or "").strip().lower()
    if has_url:
        if not clean:
            return TRANSPORT_STREAMABLE_HTTP, None
        if clean in ("http", "streamable_http", "streamable-http", "streamablehttp"):
            return TRANSPORT_STREAMABLE_HTTP, None
        if clean == "sse":
            return (TRANSPORT_STREAMABLE_HTTP if has_http_url else TRANSPORT_SSE), None
        return TRANSPORT_STREAMABLE_HTTP, f"Unsupported remote transport type `{raw_type}`."
    if not clean or clean == "stdio":
        return TRANSPORT_STDIO, None
    return TRANSPORT_STDIO, f"Unsupported STDIO transport type `{raw_type}`."


def parse_config_text(
    raw_text: str,
    *,
    filename: str = "",
    source_name: str = "manual",
    store: GatewayConfigStore | None = None,
    allow_missing_section: bool = False,
) -> list[ParsedImportCandidate]:
    """Parse JSON (`mcpServers` / `servers` / single object) or TOML (`mcp_servers`) safely."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Configuration content is empty.")

    is_toml = Path(filename).suffix.lower() == ".toml"
    data: dict[str, Any]
    if is_toml:
        loaded = tomllib.loads(text)
        if not isinstance(loaded, dict):
            raise ValueError("TOML root must be a table.")
        data = loaded
    else:
        try:
            loaded = json.loads(text)
            if not isinstance(loaded, dict):
                raise ValueError("JSON root must be an object.")
            data = loaded
        except ValueError:
            # Fallback to TOML if caller pasted Codex config without .toml extension.
            try:
                loaded_toml = tomllib.loads(text)
            except ValueError as exc:
                raise ValueError("Configuration must be valid JSON or TOML.") from exc
            if not isinstance(loaded_toml, dict):
                raise ValueError("Configuration must be valid JSON or TOML.") from None
            data = loaded_toml

    servers_map, found_section = _extract_servers_mapping(data)
    if not found_section:
        # Also allow pasting a single server entry {"command": ..., "args": ...} or {"url": ...}.
        if any(k in data for k in ("command", "url", "httpUrl", "serverUrl")):
            servers_map = {"imported_server": data}
        elif allow_missing_section:
            return []
        else:
            raise ValueError("Expected `mcpServers`, `servers`, or `mcp_servers` section in configuration.")

    assert servers_map is not None
    if not servers_map:
        return []

    existing = store.list_profiles() if store is not None else []
    batch_profiles: list[UpstreamServerProfile] = []
    batch_tags: dict[str, str] = {}
    out: list[ParsedImportCandidate] = []
    for raw_id, entry in servers_map.items():
        if not isinstance(entry, dict):
            continue
        sid = normalize_server_id(str(raw_id))
        warnings: list[str] = []
        validation_errors: list[str] = []
        secret_env: dict[str, str] = {}
        plain_env: dict[str, str] = {}
        secret_headers: dict[str, str] = {}
        bearer_token: str | None = None

        raw_http_url = str(entry.get("httpUrl") or "").strip() if entry.get("httpUrl") is not None else ""
        raw_srv_url = str(entry.get("serverUrl") or "").strip() if entry.get("serverUrl") is not None else ""
        raw_std_url = str(entry.get("url") or "").strip() if entry.get("url") is not None else ""
        raw_url = raw_http_url or raw_srv_url or raw_std_url
        raw_type = str(entry.get("transport") or entry.get("type") or "").strip()
        transport, tr_err = _normalize_import_transport(
            raw_type,
            has_http_url=bool(raw_http_url),
            has_url=bool(raw_url),
        )
        if tr_err:
            validation_errors.append(tr_err)

        if raw_url:
            command = ""
            args: tuple[str, ...] = ()
        else:
            raw_cmd = entry.get("command")
            command = str(raw_cmd or "").strip() if isinstance(raw_cmd, str) or raw_cmd is None else ""
            if raw_cmd is not None and not isinstance(raw_cmd, str):
                validation_errors.append("`command` must be a string.")
            raw_args = entry.get("args")
            if raw_args is None:
                args = ()
            elif isinstance(raw_args, str):
                args = tuple(raw_args.split())
            elif isinstance(raw_args, list):
                if not all(isinstance(x, (str, int, float)) and not isinstance(x, bool) for x in raw_args):
                    validation_errors.append("`args` items must be strings.")
                    args = ()
                else:
                    args = tuple(str(x) for x in raw_args)
            else:
                validation_errors.append("`args` must be a list of strings.")
                args = ()
            if command and detect_untrusted_launcher(command, args):
                warnings.append(
                    f"Launcher `{command}` may download or run external packages; explicit owner review required."
                )

        raw_env = entry.get("env")
        if raw_env is not None and not isinstance(raw_env, dict):
            validation_errors.append("`env` must be an object/table.")
        elif isinstance(raw_env, dict):
            for k, v in raw_env.items():
                ks, vs = str(k), str(v)
                if "${input:" in vs or "${" in vs:
                    warnings.append(f"Env `{ks}` references placeholder `{vs}`; review before enabling.")
                if looks_like_secret_env_name(ks):
                    secret_env[ks] = vs
                    warnings.append(f"Secret env `{ks}` will be stored in SecretStore.")
                else:
                    plain_env[ks] = vs

        raw_hdrs = entry.get("headers") if "headers" in entry else entry.get("http_headers")
        if raw_hdrs is not None and not isinstance(raw_hdrs, dict):
            validation_errors.append("`headers` must be an object/table.")
        elif isinstance(raw_hdrs, dict):
            for hk, hv in raw_hdrs.items():
                hks, hvs = str(hk), str(hv)
                if hks.lower() == "authorization" and hvs.lower().startswith("bearer "):
                    tok = hvs[7:].strip()
                    if "${" in tok:
                        warnings.append(f"Authorization header references placeholder `{tok}`; configure token after import.")
                    elif tok:
                        bearer_token = tok
                        warnings.append("Authorization Bearer header moved into SecretStore.")
                else:
                    if "${" in hvs:
                        warnings.append(f"Header `{hks}` references placeholder `{hvs}`; review before enabling.")
                    else:
                        secret_headers[hks] = hvs
                        warnings.append(f"Header `{hks}` moved into SecretStore.")

        bearer_env_var = entry.get("bearer_token_env_var")
        if isinstance(bearer_env_var, str) and bearer_env_var.strip():
            warnings.append(
                f"External env bearer variable `{bearer_env_var.strip()}` is not read automatically; configure token in SecretStore."
            )

        env_hdrs = entry.get("env_http_headers")
        if isinstance(env_hdrs, dict) and env_hdrs:
            hdr_names = ", ".join(sorted(str(k) for k in env_hdrs))
            warnings.append(
                f"External env HTTP headers ({hdr_names}) are not read automatically; configure values in SecretStore."
            )

        raw_cwd = entry.get("cwd") or ""
        if not isinstance(raw_cwd, str):
            validation_errors.append("`cwd` must be a string.")
            raw_cwd = ""

        timeout_seconds = 30.0
        raw_tts = entry.get("tool_timeout_sec")
        if isinstance(raw_tts, (int, float)) and not isinstance(raw_tts, bool) and 0 < float(raw_tts) <= 600:
            timeout_seconds = float(raw_tts)
        else:
            raw_to = entry.get("timeout")
            if isinstance(raw_to, (int, float)) and not isinstance(raw_to, bool):
                val_to = float(raw_to)
                if val_to >= 1000:
                    timeout_seconds = min(600.0, max(1.0, val_to / 1000.0))
                elif 1 <= val_to <= 600:
                    timeout_seconds = val_to

        raw_inc = entry.get("enabled_tools") if "enabled_tools" in entry else entry.get("includeTools")
        raw_exc = entry.get("disabled_tools") if "disabled_tools" in entry else entry.get("excludeTools")
        allowed_tools = tuple(str(x).strip() for x in raw_inc if str(x).strip()) if isinstance(raw_inc, list) else ()
        denied_tools = tuple(str(x).strip() for x in raw_exc if str(x).strip()) if isinstance(raw_exc, list) else ()

        auth_mode = AUTH_NONE
        if bearer_token:
            auth_mode = AUTH_BEARER
        elif secret_headers:
            auth_mode = AUTH_HEADERS

        allow_local = (
            raw_url.startswith("http://127.0.0.1")
            or raw_url.startswith("http://localhost")
            or raw_url.startswith("http://[::1]")
        )
        profile = UpstreamServerProfile(
            server_id=sid,
            name=str(entry.get("name") or raw_id),
            transport=transport,
            enabled=False,
            autostart=False,
            command=command,
            args=args,
            cwd=raw_cwd.strip(),
            env=plain_env,
            url=raw_url,
            auth_mode=auth_mode,
            allow_local_endpoint=allow_local,
            min_profile="allowlist",
            allowed_tools=allowed_tools,
            denied_tools=denied_tools,
            restrict_tools=bool(allowed_tools),
            timeout_seconds=timeout_seconds,
            approved_by_owner=False,
            notes=f"Imported from {source_name}",
        )
        validation_errors.extend(profile.validate())
        if profile.transport != TRANSPORT_STDIO and profile.url:
            try:
                validate_upstream_url(profile.url, allow_local_endpoint=profile.allow_local_endpoint)
            except ValueError as exc:
                validation_errors.append(str(exc))

        cand_tag = _ephemeral_secret_tag(secret_env, bearer_token, secret_headers)
        dedup = classify_server_dedup(
            profile,
            [*existing, *batch_profiles],
            cand_secret_env_keys=secret_env.keys(),
            cand_has_bearer=bool(bearer_token),
            cand_header_keys=secret_headers.keys(),
            cand_ephemeral_secret_tag=cand_tag,
            existing_ephemeral_tags=batch_tags,
        )
        batch_profiles.append(profile)
        if cand_tag:
            batch_tags[profile.server_id] = cand_tag
        dup_id = dedup.matched_server_id if dedup.kind in (DEDUP_EXACT, DEDUP_ID_CONFLICT) else None
        if dedup.kind == DEDUP_EXACT and dedup.matched_server_id:
            warnings.append(f"Exact duplicate detected: server `{dedup.matched_server_id}` already configured.")
        elif dedup.kind == DEDUP_ID_CONFLICT and dedup.matched_server_id:
            warnings.append(f"Server ID `{dedup.matched_server_id}` conflicts with an existing configuration.")
        elif dedup.kind == DEDUP_POTENTIAL and dedup.matched_server_id:
            warnings.append(f"Potential duplicate of `{dedup.matched_server_id}`: {dedup.reason}")
        out.append(
            ParsedImportCandidate(
                source_name=source_name,
                profile=profile,
                secret_env=secret_env,
                bearer_token=bearer_token,
                secret_headers=secret_headers,
                warnings=tuple(warnings),
                duplicate_of=dup_id,
                dedup_kind=dedup.kind,
                matched_server_id=dedup.matched_server_id,
                dedup_reason=dedup.reason,
                validation_errors=tuple(dict.fromkeys(validation_errors)),
            )
        )
    return out


def parse_config_file(path: Path, *, store: GatewayConfigStore | None = None, source_name: str = "") -> list[ParsedImportCandidate]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return parse_config_text(
        text,
        filename=str(path),
        source_name=source_name or Path(path).name,
        store=store,
        allow_missing_section=True,
    )
