"""Safe, factual AI-agent activity adapters for Codex, Claude Code, and Antigravity.

Follows officially documented integration surfaces only:
- Live MCP OAuth / session activity via MCP Core (client identification).
- Opt-in local lifecycle hooks posted to loopback ``POST /api/v1/activity/agent-hook``
  authenticated strictly with an isolated ``activity:hook`` bearer token (full admin tokens rejected):
  - **Claude Code** (VERIFIED — official Anthropic Hooks reference ``settings.json`` ``hooks``):
    ``SessionStart``, ``UserPromptSubmit``, ``PreToolUse``, ``PermissionRequest``, ``PostToolUse``,
    ``PostToolUseFailure``, ``Notification``, ``SubagentStart``, ``SubagentStop``, ``Stop``, ``SessionEnd``.
  - **Google Antigravity** (VERIFIED — official built-in Antigravity ``hooks.json`` reference,
    ``type: "command"`` stdin camelCase protojson): ``SessionStart``, ``PreToolUse``, ``PostToolUse``,
    ``PreInvocation``, ``PostInvocation``, ``Stop`` (``conversationId``, ``hookEventName``,
    ``toolCall.name``, ``error``, ``terminationReason``). HTTP hook transport & permission-prompt
    hook events are ``unavailable``.
  - **OpenAI Codex CLI** (VERIFIED for ``config.toml`` top-level ``notify`` -> ``agent-turn-complete``
    with ``thread-id`` / ``turn-id``; per-tool / permission ``hooks.json`` events are ``NOT_VERIFIED``).
- ACP Connector SDK 1.6 stdio agent sessions (OpenCode/Codex & Antigravity; Claude Code ``unavailable``).
- Environment-inherited Antigravity ``ConversationService`` availability check
  (never probes ports or scrapes external processes/files).

Unsupported capabilities (background process scraping, remote CLI permission bypass,
unexposed model names or progress percentages) are marked ``unavailable`` or ``NOT_VERIFIED`` and never simulated.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import shutil
import time
from typing import Any

from app.core.redaction import SecretRedactor

SUPPORTED_AGENTS: tuple[str, ...] = ("codex", "claude_code", "antigravity")
AGENT_READINESS_STATES: tuple[str, ...] = (
    "installed",
    "configured",
    "connected",
    "active",
    "unavailable",
    "unsupported",
)

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")
_SAFE_TOOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$")
MAX_HOOK_PAYLOAD_BYTES = 16_384

_FORBIDDEN_HOOK_CONFIRM_KEYS: frozenset[str] = frozenset(
    {
        "on_approve",
        "on_reject",
        "approve_callback",
        "reject_callback",
        "approve_action",
        "bypass_permissions",
        "override_system_page",
    }
)

_VERIFIED_CLAUDE_HOOK_EVENTS: frozenset[str] = frozenset(
    {
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "PermissionRequest",
        "Notification",
        "SubagentStart",
        "SubagentStop",
        "Stop",
        "SessionEnd",
    }
)

_VERIFIED_ANTIGRAVITY_HOOK_EVENTS: frozenset[str] = frozenset(
    {
        "SessionStart",
        "PreToolUse",
        "PostToolUse",
        "PreInvocation",
        "PostInvocation",
        "Stop",
    }
)

_VERIFIED_CODEX_HOOK_EVENTS: frozenset[str] = frozenset({"agent-turn-complete"})


@dataclass(frozen=True)
class AgentClientIdentity:
    """Verified AI-agent identity inferred from MCP client metadata."""

    agent_id: str
    display_name: str
    mechanism: str


def identify_ai_agent_client(client_id: str, client_name: str = "") -> AgentClientIdentity | None:
    """Classify an MCP client into a known AI agent when factual metadata matches."""
    combined = f"{client_name or ''} {client_id or ''}".strip().lower()
    if not combined:
        return None
    if any(tok in combined for tok in ("claude code", "claude-code", "claude_code", "anthropic-claude", "claude")):
        return AgentClientIdentity(
            agent_id="claude_code",
            display_name="Claude Code",
            mechanism="mcp_oauth_session",
        )
    if any(tok in combined for tok in ("antigravity", "gemini-agy", "google-antigravity")):
        return AgentClientIdentity(
            agent_id="antigravity",
            display_name="Antigravity",
            mechanism="mcp_oauth_session",
        )
    if re.search(r"(?:^|[\s_.:/-])agy(?:$|[\s_.:/-])", combined):
        return AgentClientIdentity(
            agent_id="antigravity",
            display_name="Antigravity",
            mechanism="mcp_oauth_session",
        )
    if any(tok in combined for tok in ("codex", "openai-codex", "codex-cli")):
        return AgentClientIdentity(
            agent_id="codex",
            display_name="Codex",
            mechanism="mcp_oauth_session",
        )
    return None


def _sanitize_token(raw: Any, pattern: re.Pattern[str], fallback: str = "") -> str:
    val = str(raw or "").strip()
    if not val:
        return fallback
    if pattern.fullmatch(val):
        return val
    cleaned = re.sub(r"[^A-Za-z0-9._:-]+", "_", val).strip("_")[:64]
    return cleaned if cleaned and pattern.fullmatch(cleaned) else fallback


def parse_agent_hook_payload(
    payload: dict[str, Any],
    *,
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Validate and normalize an official Claude Code, Codex, or Antigravity hook payload.

    Extracts ONLY factual event metadata (agent, session identifier, lifecycle phase,
    and sanitized tool name). Prompt contents, tool inputs/outputs, transcripts,
    model guesses, and progress percentages are dropped.
    """
    if not isinstance(payload, dict):
        raise ValueError("Agent hook payload must be a JSON object")

    bad_keys = _FORBIDDEN_HOOK_CONFIRM_KEYS.intersection(payload.keys())
    if bad_keys or payload.get("confirmation_supported") is True:
        raise ValueError("Agent hooks cannot request or spoof interactive confirmations")

    raw_agent = str(payload.get("agent") or payload.get("source") or "").strip().lower()
    notify_type = str(payload.get("type") or "").strip().lower()
    hook_event = str(
        payload.get("hook_event_name")
        or payload.get("hookEventName")
        or payload.get("event")
        or ""
    ).strip()

    if raw_agent in ("claude", "claude-code", "claude_code"):
        agent_id, display_name = "claude_code", "Claude Code"
    elif raw_agent in ("codex", "codex-cli", "openai-codex"):
        agent_id, display_name = "codex", "Codex"
    elif raw_agent in ("antigravity", "agy"):
        agent_id, display_name = "antigravity", "Antigravity"
    elif notify_type == "agent-turn-complete" or "thread-id" in payload or "turn-id" in payload:
        agent_id, display_name = "codex", "Codex"
    elif (
        hook_event in ("PreInvocation", "PostInvocation")
        or "conversationId" in payload
        or "conversation_id" in payload
        or isinstance(payload.get("toolCall"), dict)
    ):
        agent_id, display_name = "antigravity", "Antigravity"
    elif hook_event in _VERIFIED_CLAUDE_HOOK_EVENTS:
        agent_id, display_name = "claude_code", "Claude Code"
    else:
        raise ValueError("Unrecognized or unsupported AI agent hook source")

    raw_session = (
        payload.get("session_id")
        or payload.get("conversationId")
        or payload.get("conversation_id")
        or payload.get("thread-id")
        or payload.get("thread_id")
        or "default"
    )
    session_key = _sanitize_token(raw_session, _SAFE_ID_RE, fallback="default")[:36]
    tool_call_obj = payload.get("toolCall")
    nested_tool_name = tool_call_obj.get("name") if isinstance(tool_call_obj, dict) else None
    tool_name = _sanitize_token(
        payload.get("tool_name") or nested_tool_name or payload.get("tool"),
        _SAFE_TOOL_RE,
        fallback="",
    )

    if notify_type == "agent-turn-complete" and not hook_event:
        hook_event = "agent-turn-complete"
    if not hook_event:
        raise ValueError("Missing official hook_event_name, hookEventName, or notify type")

    ev_norm = hook_event.strip()
    if agent_id == "codex" and ev_norm not in _VERIFIED_CODEX_HOOK_EVENTS:
        raise ValueError(f"Unverified Codex lifecycle hook event: {ev_norm!r}")
    if agent_id == "antigravity" and ev_norm not in _VERIFIED_ANTIGRAVITY_HOOK_EVENTS:
        raise ValueError(f"Unsupported Antigravity hooks.json event: {ev_norm!r}")
    if agent_id == "claude_code" and ev_norm not in _VERIFIED_CLAUDE_HOOK_EVENTS:
        raise ValueError(f"Unsupported Claude Code hook event: {ev_norm!r}")

    agy_error = str(payload.get("error") or "").strip() if agent_id == "antigravity" else ""
    agy_term_reason = str(payload.get("terminationReason") or "").strip().upper() if agent_id == "antigravity" else ""

    state: str
    confirmation_note = ""
    if ev_norm in ("SessionStart", "UserPromptSubmit", "PreToolUse", "SubagentStart", "PreInvocation"):
        state = "agent_working"
        phase_ru = f"Инструмент: {tool_name}" if tool_name else f"Фаза: {ev_norm}"
        phase_en = f"Tool: {tool_name}" if tool_name else f"Phase: {ev_norm}"
    elif ev_norm == "PermissionRequest":
        state = "awaiting_confirmation"
        confirmation_note = "external_cli_unavailable"
        phase_ru = (
            f"Ожидает подтверждения в терминале агента ({tool_name})"
            if tool_name
            else "Ожидает подтверждения в терминале агента"
        )
        phase_en = (
            f"Awaiting approval in agent terminal ({tool_name})"
            if tool_name
            else "Awaiting approval in agent terminal"
        )
    elif ev_norm == "PostToolUseFailure" or (ev_norm == "PostToolUse" and agy_error) or (
        ev_norm == "Stop" and (agy_term_reason == "ERROR" or agy_error)
    ):
        state = "error"
        phase_ru = f"Ошибка инструмента {tool_name}" if tool_name else "Ошибка шага агента"
        phase_en = f"Tool failed: {tool_name}" if tool_name else "Agent step failed"
    elif ev_norm == "Notification":
        notif_type = _sanitize_token(payload.get("notification_type"), _SAFE_ID_RE, fallback="notification")
        if notif_type == "permission_prompt":
            state = "awaiting_confirmation"
            confirmation_note = "external_cli_unavailable"
            phase_ru = "Запрос разрешения в интерфейсе агента"
            phase_en = "Permission prompt in agent interface"
        else:
            state = "completed"
            phase_ru = f"Уведомление ({notif_type})"
            phase_en = f"Notification ({notif_type})"
    elif ev_norm in (
        "PostToolUse",
        "SubagentStop",
        "PostInvocation",
        "Stop",
        "SessionEnd",
        "agent-turn-complete",
    ):
        state = "completed"
        phase_ru = f"Завершено ({tool_name})" if tool_name else f"Шаг завершён ({ev_norm})"
        phase_en = f"Completed ({tool_name})" if tool_name else f"Step completed ({ev_norm})"
    else:
        raise ValueError(f"Unsupported hook_event_name: {ev_norm!r}")

    if redactor is not None:
        phase_ru = redactor.redact_text(phase_ru)
        phase_en = redactor.redact_text(phase_en)

    return {
        "event_id": f"agent:{agent_id}:{session_key}",
        "category": "agents",
        "state": state,
        "source": agent_id,
        "title": f"{display_name} · {tool_name}" if tool_name else display_name,
        "titles": {
            "ru": f"{display_name} · {tool_name}" if tool_name else display_name,
            "en": f"{display_name} · {tool_name}" if tool_name else display_name,
        },
        "detail": phase_en,
        "details": {"ru": phase_ru, "en": phase_en},
        "icon": "bot",
        "confirmation_note": confirmation_note,
        "nav_page_id": "clients",
        "updated_at": time.time(),
    }


def probe_antigravity_conversation_env() -> bool:
    """Check whether Antigravity ConversationService env vars are inherited in this process.

    Never probes undocumented ports, never reads process command lines, and never logs
    or returns ``ANTIGRAVITY_CSRF_TOKEN``.
    """
    addr = (os.environ.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
    csrf = (os.environ.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
    return bool(addr and csrf)


def describe_agent_integrations(
    *,
    configured_agents: set[str] | frozenset[str] | None = None,
    connected_agents: set[str] | frozenset[str] | None = None,
    active_agents: set[str] | frozenset[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Return factual, read-only availability and 6-state readiness for Codex, Claude Code, and Antigravity.

    Readiness states per agent:
    - ``active``: live tool/task/hook execution currently in progress.
    - ``connected``: live authenticated MCP/OAuth client session or active ACP session.
    - ``configured``: MCP OAuth client, ACP provider, or verified hook integration configured locally.
    - ``installed``: CLI/runtime detected on PATH, integration not currently active/connected.
    - ``unavailable``: CLI/runtime not found and no active/configured session on this host.
    - ``unsupported``: reserved for capabilities not offered by official interfaces (never simulated).
    """
    codex_cli = bool(shutil.which("codex") or shutil.which("opencode"))
    claude_cli = bool(shutil.which("claude"))
    agy_cli = bool(shutil.which("agy") or shutil.which("antigravity"))
    agy_conv_env = probe_antigravity_conversation_env()

    cfg_set = set(configured_agents or ())
    conn_set = set(connected_agents or ())
    act_set = set(active_agents or ())
    if agy_conv_env:
        cfg_set.add("antigravity")

    def _state_for(agent_id: str, cli_ok: bool) -> str:
        if agent_id in act_set:
            return "active"
        if agent_id in conn_set:
            return "connected"
        if agent_id in cfg_set:
            return "configured"
        if cli_ok:
            return "installed"
        return "unavailable"

    return {
        "codex": {
            "agent_id": "codex",
            "display_name": "OpenAI Codex",
            "cli_detected": codex_cli,
            "readiness_state": _state_for("codex", codex_cli),
            "verified_hook_events": sorted(_VERIFIED_CODEX_HOOK_EVENTS),
            "hook_auth_scope": "activity:hook",
            "unsupported_features": [
                "passive_process_scraping",
                "remote_permission_approval",
                "model_and_progress_percent",
            ],
            "feature_states": {
                "mcp_session_activity": "configured" if "codex" in cfg_set else ("installed" if codex_cli else "unavailable"),
                "lifecycle_hooks_ingest": "configured" if "codex" in cfg_set else "installed",
                "turn_complete_notify_hook": "configured" if "codex" in cfg_set else "installed",
                "pre_post_tool_hooks": "unsupported",
                "acp_stdio_sessions": "configured" if "codex" in cfg_set else ("installed" if codex_cli else "unavailable"),
                "passive_process_scraping": "unsupported",
                "remote_permission_approval": "unsupported",
                "model_and_progress_percent": "unsupported",
            },
            "capabilities": {
                "mcp_session_activity": "available",
                "lifecycle_hooks_ingest": "available",
                "turn_complete_notify_hook": "available",
                "pre_post_tool_hooks": "NOT_VERIFIED",
                "acp_stdio_sessions": "available",
                "passive_process_scraping": "unavailable",
                "remote_permission_approval": "unavailable",
                "model_and_progress_percent": "unavailable",
            },
        },
        "claude_code": {
            "agent_id": "claude_code",
            "display_name": "Claude Code",
            "cli_detected": claude_cli,
            "readiness_state": _state_for("claude_code", claude_cli),
            "verified_hook_events": sorted(_VERIFIED_CLAUDE_HOOK_EVENTS),
            "hook_auth_scope": "activity:hook",
            "unsupported_features": [
                "acp_stdio_sessions",
                "passive_process_scraping",
                "remote_permission_approval",
                "model_and_progress_percent",
            ],
            "feature_states": {
                "mcp_session_activity": "configured" if "claude_code" in cfg_set else ("installed" if claude_cli else "unavailable"),
                "lifecycle_hooks_ingest": "configured" if "claude_code" in cfg_set else ("installed" if claude_cli else "unavailable"),
                "acp_stdio_sessions": "unsupported",
                "passive_process_scraping": "unsupported",
                "remote_permission_approval": "unsupported",
                "model_and_progress_percent": "unsupported",
            },
            "capabilities": {
                "mcp_session_activity": "available",
                "lifecycle_hooks_ingest": "available",
                "acp_stdio_sessions": "unavailable",
                "passive_process_scraping": "unavailable",
                "remote_permission_approval": "unavailable",
                "model_and_progress_percent": "unavailable",
            },
        },
        "antigravity": {
            "agent_id": "antigravity",
            "display_name": "Google Antigravity",
            "cli_detected": agy_cli,
            "readiness_state": _state_for("antigravity", agy_cli or agy_conv_env),
            "verified_hook_events": sorted(_VERIFIED_ANTIGRAVITY_HOOK_EVENTS),
            "hook_auth_scope": "activity:hook",
            "unsupported_features": [
                "http_hook_transport",
                "permission_prompt_hook",
                "passive_process_scraping",
                "remote_permission_approval",
                "model_and_progress_percent",
            ],
            "feature_states": {
                "mcp_session_activity": "configured" if "antigravity" in cfg_set else ("installed" if agy_cli else "unavailable"),
                "lifecycle_hooks_ingest": "configured" if "antigravity" in cfg_set else ("installed" if agy_cli else "unavailable"),
                "http_hook_transport": "unsupported",
                "permission_prompt_hook": "unsupported",
                "acp_stdio_sessions": "configured" if "antigravity" in cfg_set else ("installed" if agy_cli else "unavailable"),
                "conversation_service_env": "connected" if agy_conv_env else "unavailable",
                "passive_process_scraping": "unsupported",
                "remote_permission_approval": "unsupported",
                "model_and_progress_percent": "unsupported",
            },
            "capabilities": {
                "mcp_session_activity": "available",
                "lifecycle_hooks_ingest": "available",
                "http_hook_transport": "unavailable",
                "permission_prompt_hook": "unavailable",
                "acp_stdio_sessions": "available",
                "conversation_service_env": "available" if agy_conv_env else "unavailable",
                "passive_process_scraping": "unavailable",
                "remote_permission_approval": "unavailable",
                "model_and_progress_percent": "unavailable",
            },
        },
    }
