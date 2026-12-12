"""Unified MCP ToolRegistry: single source of truth for discovery and call authorization."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

if __package__:
    from .desktop.models import DesktopPolicyStore, desktop_tool_permissions
    from .oauth_execution import ExecutionApprovals
    from .oauth_store import OAuthStore
else:
    from desktop.models import DesktopPolicyStore, desktop_tool_permissions  # type: ignore[no-redef]
    from oauth_execution import ExecutionApprovals  # type: ignore[no-redef]
    from oauth_store import OAuthStore  # type: ignore[no-redef]

EXEC_WINDOWS = "oauth_windows_command"
EXEC_SSH = "oauth_ssh_command"
EXEC_MANAGED = "oauth_managed_server"
TASK_START = "task_start"
TASK_STATUS = "task_status"
TASK_LIST = "task_list"
TASK_OUTPUT = "task_output"
TASK_RESULT = "task_result"
TASK_CANCEL = "task_cancel"
TASK_RESTART = "task_restart"
TASK_ARTIFACTS = "task_artifacts"
TASK_TOOLS = frozenset({
    TASK_START,
    TASK_STATUS,
    TASK_LIST,
    TASK_OUTPUT,
    TASK_RESULT,
    TASK_CANCEL,
    TASK_RESTART,
    TASK_ARTIFACTS,
})
SERVER_LIST = "server_list"
SERVER_START = "server_start"
SERVER_STOP = "server_stop"
SERVER_RESTART = "server_restart"
SERVER_STATUS = "server_status"
SERVER_LOGS = "server_logs"
SERVER_METRICS = "server_metrics"
SERVER_HEALTH = "server_health"
SERVER_TOOLS = frozenset({
    SERVER_LIST,
    SERVER_START,
    SERVER_STOP,
    SERVER_RESTART,
    SERVER_STATUS,
    SERVER_LOGS,
    SERVER_METRICS,
    SERVER_HEALTH,
})
WS_LIST = "workspace_list"
WS_INFO = "workspace_info"
WS_TREE = "workspace_tree"
WS_READ = "workspace_read_file"
CODEX_REVIEW = "codex_review"
WS_WRITE = "workspace_write_file"
WS_SEARCH = "workspace_search"
WS_PATCH = "workspace_apply_patch"
WS_MOVE = "workspace_move_file"
WS_DELETE = "workspace_delete_file"
WS_DIFF = "workspace_diff"
WS_HISTORY = "workspace_history"
WS_RUN_TASK = "workspace_run_task"
WORKSPACE_TOOLS = frozenset({
    WS_LIST,
    WS_INFO,
    WS_TREE,
    WS_READ,
    WS_WRITE,
    WS_SEARCH,
    WS_PATCH,
    WS_MOVE,
    WS_DELETE,
    WS_DIFF,
    WS_HISTORY,
    WS_RUN_TASK,
})
GIT_STATUS = "git_status"
GIT_DIFF = "git_diff"
GIT_LOG = "git_log"
GIT_BRANCHES = "git_branches"
GIT_CHECKOUT = "git_checkout"
GIT_COMMIT = "git_commit"
GIT_TOOLS = frozenset({
    GIT_STATUS,
    GIT_DIFF,
    GIT_LOG,
    GIT_BRANCHES,
    GIT_CHECKOUT,
    GIT_COMMIT,
})
DT_SCREENSHOT = "desktop_screenshot"
DT_LIST_WINDOWS = "desktop_list_windows"
DT_LIST_MONITORS = "desktop_list_monitors"
DT_OPEN_APP = "desktop_open_app"
DT_CLOSE_WINDOW = "desktop_close_window"
DT_FOCUS_WINDOW = "desktop_focus_window"
DT_GET_UI_TREE = "desktop_get_ui_tree"
DT_CLICK = "desktop_click"
DT_TYPE = "desktop_type"
DT_KEYPRESS = "desktop_keypress"
DT_SCROLL = "desktop_scroll"
DT_DRAG = "desktop_drag"
DT_WAIT_FOR_ELEMENT = "desktop_wait_for_element"
DESKTOP_VIEW_TOOLS = frozenset({
    DT_SCREENSHOT,
    DT_LIST_WINDOWS,
    DT_LIST_MONITORS,
    DT_GET_UI_TREE,
    DT_WAIT_FOR_ELEMENT,
})
DESKTOP_CONTROL_TOOLS = frozenset({
    DT_OPEN_APP,
    DT_CLOSE_WINDOW,
    DT_FOCUS_WINDOW,
    DT_CLICK,
    DT_TYPE,
    DT_KEYPRESS,
    DT_SCROLL,
    DT_DRAG,
})
DESKTOP_TOOLS = DESKTOP_VIEW_TOOLS | DESKTOP_CONTROL_TOOLS
EXT_LIST = "extension_list"
EXT_INFO = "extension_info"
EXT_CALL_TOOL = "extension_call_tool"
EXT_ENABLE = "extension_enable"
EXT_DISABLE = "extension_disable"
EXT_LOGS = "extension_logs"
EXTENSION_TOOLS = frozenset({
    EXT_LIST,
    EXT_INFO,
    EXT_CALL_TOOL,
    EXT_ENABLE,
    EXT_DISABLE,
    EXT_LOGS,
})
EXTENSION_ALLOWLIST_TOOLS = frozenset({EXT_LIST, EXT_INFO, EXT_CALL_TOOL, EXT_LOGS})
EXTENSION_FULL_TOOLS = frozenset({EXT_ENABLE, EXT_DISABLE})
RM_DEVICE_LIST = "device_list"
RM_DEVICE_INFO = "device_info"
RM_DEVICE_HEALTH = "device_health"
RM_SSH_EXECUTE = "ssh_execute"
RM_SSH_TASK_START = "ssh_task_start"
RM_SFTP_LIST = "sftp_list"
RM_SFTP_DOWNLOAD = "sftp_download"
RM_SFTP_UPLOAD = "sftp_upload"
RM_SVC_LIST = "remote_service_list"
RM_SVC_START = "remote_service_start"
RM_SVC_STOP = "remote_service_stop"
RM_METRICS = "remote_metrics"
REMOTE_TOOLS = frozenset({
    RM_DEVICE_LIST,
    RM_DEVICE_INFO,
    RM_DEVICE_HEALTH,
    RM_SSH_EXECUTE,
    RM_SSH_TASK_START,
    RM_SFTP_LIST,
    RM_SFTP_DOWNLOAD,
    RM_SFTP_UPLOAD,
    RM_SVC_LIST,
    RM_SVC_START,
    RM_SVC_STOP,
    RM_METRICS,
})
BASIC_TOOLS = frozenset({"server_info"})
EXEC_TOOLS = (
    frozenset({EXEC_WINDOWS, EXEC_SSH, EXEC_MANAGED, CODEX_REVIEW})
    | TASK_TOOLS
    | SERVER_TOOLS
    | WORKSPACE_TOOLS
    | GIT_TOOLS
    | DESKTOP_TOOLS
    | EXTENSION_TOOLS
    | REMOTE_TOOLS
)
OAUTH_TOOLS = (
    BASIC_TOOLS
    | {EXEC_WINDOWS, EXEC_SSH}
    | TASK_TOOLS
    | SERVER_TOOLS
    | WORKSPACE_TOOLS
    | GIT_TOOLS
    | EXTENSION_ALLOWLIST_TOOLS
    | REMOTE_TOOLS
)
FULL_TOOLS = OAUTH_TOOLS | {EXEC_MANAGED} | EXTENSION_FULL_TOOLS
ALL_REGISTERED_OAUTH_TOOLS = FULL_TOOLS | DESKTOP_TOOLS | {CODEX_REVIEW}

_PROFILE_RANK = {"safe": 0, "allowlist": 1, "full": 2}

BUILTIN_TOOL_DESCRIPTIONS: dict[str, str] = {
    "server_info": "Safe read-only connectivity check and caller profile summary.",
    EXEC_WINDOWS: "Run a local Windows command synchronously under profile policy.",
    EXEC_SSH: "Run a remote SSH command synchronously via host/command allowlist or full access.",
    EXEC_MANAGED: "Legacy Full-only shortcut to list, start, or stop local servers.",
    TASK_START: "Queue a durable asynchronous background command or SSH task.",
    TASK_STATUS: "Inspect status, elapsed time, and progress of an owned task.",
    TASK_LIST: "List durable background tasks owned by the calling OAuth client.",
    TASK_OUTPUT: "Read paginated, secret-redacted stdout/stderr from a task spool.",
    TASK_RESULT: "Return final exit code, outcome, and summary artifact of a task.",
    TASK_CANCEL: "Cancel a queued or running owned task and terminate its process tree.",
    TASK_RESTART: "Re-enqueue a completed, failed, cancelled, or interrupted owned task.",
    TASK_ARTIFACTS: "List or read paginated output artifacts produced by an owned task.",
    SERVER_LIST: "List configured managed local servers visible to the caller.",
    SERVER_START: "Start a managed server with optional dependency chain and readiness check.",
    SERVER_STOP: "Stop a controlled managed server started within scope.",
    SERVER_RESTART: "Restart a controlled managed server and wait for readiness.",
    SERVER_STATUS: "Inspect runtime status, uptime, and linked task of a managed server.",
    SERVER_LOGS: "Read paginated, secret-redacted logs of an authorized managed server.",
    SERVER_METRICS: "Collect CPU, RAM, and thread metrics of an authorized server.",
    SERVER_HEALTH: "Inspect or run the readiness health probe for a managed server.",
    WS_LIST: "List registered workspaces accessible to the caller profile.",
    WS_INFO: "Inspect workspace language, Git/venv metadata, commands, and ACL.",
    WS_TREE: "List bounded workspace directory tree respecting exclusions.",
    CODEX_REVIEW: "One document review through Codex, explicitly enabled by its owner.",
    WS_READ: "Read bounded file lines from a workspace with secret redaction.",
    WS_WRITE: "Write or create a workspace file atomically with SHA-256 check and snapshot.",
    WS_SEARCH: "Search text or regex across non-ignored files in a workspace.",
    WS_PATCH: "Apply exact edits or unified diff atomically with SHA-256 precondition.",
    WS_MOVE: "Move or rename a file inside a workspace with write+delete checks.",
    WS_DELETE: "Delete a workspace file under SHA-256 check and save rollback snapshot.",
    WS_DIFF: "Show Git diff or diff against a local file edit snapshot.",
    WS_HISTORY: "List file edit snapshots or roll back a file to an earlier snapshot.",
    WS_RUN_TASK: "Run an owner-defined named workspace command in its toolchain.",
    GIT_STATUS: "Inspect Git branch and working tree status inside a workspace.",
    GIT_DIFF: "Show bounded, secret-redacted Git diff inside a workspace.",
    GIT_LOG: "Show recent Git commit history inside an authorized workspace.",
    GIT_BRANCHES: "List local Git branches inside an authorized workspace.",
    GIT_CHECKOUT: "Switch or create a local Git branch inside a workspace.",
    GIT_COMMIT: "Stage specified workspace paths and create a Git commit.",
    DT_SCREENSHOT: "Capture a bounded PNG screenshot of the desktop or window.",
    DT_LIST_WINDOWS: "List visible top-level windows with protected titles masked.",
    DT_LIST_MONITORS: "List monitors, virtual desktop bounds, and DPI scales.",
    DT_OPEN_APP: "Launch an owner-approved Windows executable without shell.",
    DT_CLOSE_WINDOW: "Request window closure via WM_CLOSE on allowed non-elevated windows.",
    DT_FOCUS_WINDOW: "Focus, restore, move, or resize an allowed window.",
    DT_GET_UI_TREE: "Inspect bounded Windows UI Automation tree with passwords redacted.",
    DT_CLICK: "Click a UI Automation control or screen coordinate.",
    DT_TYPE: "Type Unicode text into a non-sensitive UI input control.",
    DT_KEYPRESS: "Send a keyboard key or shortcut (blocking SAS/Win+L).",
    DT_SCROLL: "Scroll vertically or horizontally via mouse wheel input.",
    DT_DRAG: "Drag the pointer smoothly between screen coordinates.",
    DT_WAIT_FOR_ELEMENT: "Wait boundedly for a matching UI Automation element to appear.",
    EXT_LIST: "List installed extensions and official catalog visible to caller.",
    EXT_INFO: "Inspect extension metadata, permissions, visible tools, and status.",
    EXT_CALL_TOOL: "Invoke an allowed tool provided by an enabled extension worker.",
    EXT_ENABLE: "Enable an installed extension and start its worker (Full only).",
    EXT_DISABLE: "Disable an installed extension and stop its worker (Full only).",
    EXT_LOGS: "Read secret-redacted logs from an extension worker process.",
    RM_DEVICE_LIST: "List configured remote SSH/SFTP device profiles accessible to caller.",
    RM_DEVICE_INFO: "Inspect a remote device profile and its recent redacted logs.",
    RM_DEVICE_HEALTH: "Check remote SSH connectivity with strict known_hosts validation.",
    RM_SSH_EXECUTE: "Execute an SSH command on a named device profile.",
    RM_SSH_TASK_START: "Start an asynchronous remote SSH job on a named device profile.",
    RM_SFTP_LIST: "List directory entries inside allowed SFTP roots on a device.",
    RM_SFTP_DOWNLOAD: "Download a bounded file from an allowed SFTP root on a device.",
    RM_SFTP_UPLOAD: "Upload bounded content into an allowed SFTP directory.",
    RM_SVC_LIST: "List allowed remote OS services without automatic sudo.",
    RM_SVC_START: "Start an allowed OS service on a configured remote device.",
    RM_SVC_STOP: "Stop an allowed OS service on a configured remote device.",
    RM_METRICS: "Collect CPU, RAM, disk, and uptime metrics from a remote device.",
}


@dataclass(frozen=True)
class ToolSpec:
    """Metadata describing a registered MCP tool and its minimum access profile."""

    name: str
    category: str
    min_profile: str = "safe"
    requires_execution: bool = False
    description: str = ""


class ToolRegistry:
    """Fail-closed registry enforcing profile, temporary grants, and emergency stop."""

    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}
        self.register(
            ToolSpec(
                "server_info",
                "core",
                min_profile="safe",
                requires_execution=False,
                description=BUILTIN_TOOL_DESCRIPTIONS["server_info"],
            )
        )
        self.register(
            ToolSpec(
                EXEC_WINDOWS,
                "execution",
                min_profile="allowlist",
                requires_execution=True,
                description=BUILTIN_TOOL_DESCRIPTIONS[EXEC_WINDOWS],
            )
        )
        self.register(
            ToolSpec(
                EXEC_SSH,
                "execution",
                min_profile="allowlist",
                requires_execution=True,
                description=BUILTIN_TOOL_DESCRIPTIONS[EXEC_SSH],
            )
        )
        self.register(
            ToolSpec(
                EXEC_MANAGED,
                "execution",
                min_profile="full",
                requires_execution=True,
                description=BUILTIN_TOOL_DESCRIPTIONS[EXEC_MANAGED],
            )
        )
        for task_tool in sorted(TASK_TOOLS):
            self.register(
                ToolSpec(
                    task_tool,
                    "tasks",
                    min_profile="allowlist",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[task_tool],
                )
            )
        for server_tool in sorted(SERVER_TOOLS):
            self.register(
                ToolSpec(
                    server_tool,
                    "servers",
                    min_profile="allowlist",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[server_tool],
                )
            )
        for ws_tool in sorted(WORKSPACE_TOOLS | {CODEX_REVIEW}):
            self.register(
                ToolSpec(
                    ws_tool,
                    "workspaces",
                    min_profile="allowlist",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[ws_tool],
                )
            )
        for git_tool in sorted(GIT_TOOLS):
            self.register(
                ToolSpec(
                    git_tool,
                    "git",
                    min_profile="allowlist",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[git_tool],
                )
            )
        for dt_tool in sorted(DESKTOP_TOOLS):
            self.register(
                ToolSpec(
                    dt_tool,
                    "desktop",
                    min_profile="allowlist",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[dt_tool],
                )
            )
        for ext_tool in sorted(EXTENSION_ALLOWLIST_TOOLS):
            self.register(
                ToolSpec(
                    ext_tool,
                    "extensions",
                    min_profile="allowlist",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[ext_tool],
                )
            )
        for ext_full_tool in sorted(EXTENSION_FULL_TOOLS):
            self.register(
                ToolSpec(
                    ext_full_tool,
                    "extensions",
                    min_profile="full",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[ext_full_tool],
                )
            )
        for remote_tool in sorted(REMOTE_TOOLS):
            self.register(
                ToolSpec(
                    remote_tool,
                    "remote",
                    min_profile="allowlist",
                    requires_execution=True,
                    description=BUILTIN_TOOL_DESCRIPTIONS[remote_tool],
                )
            )

    def register(self, spec: ToolSpec) -> None:
        if spec.min_profile not in _PROFILE_RANK:
            raise ValueError(f"Unknown min_profile: {spec.min_profile!r}")
        self._specs[spec.name] = spec

    def registered_names(self) -> frozenset[str]:
        return frozenset(self._specs)

    def all_specs(self) -> tuple[ToolSpec, ...]:
        """Return all registered tool specifications."""
        return tuple(self._specs.values())

    def allowed_tools(
        self,
        store: OAuthStore | None,
        principal: Any,
        execution: ExecutionApprovals | None = None,
        *,
        desktop_policy_store: DesktopPolicyStore | None = None,
    ) -> frozenset[str]:
        if store is None or execution is None or principal is None:
            return BASIC_TOOLS
        if execution.emergency_stopped():
            return BASIC_TOOLS
        client_id = getattr(principal, "client_id", None)
        scopes = getattr(principal, "scopes", None) or []
        if not isinstance(client_id, str) or "mcp:read" not in scopes:
            return BASIC_TOOLS
        if not execution.client_approved(client_id):
            return BASIC_TOOLS

        profile = execution.profile_for(client_id)
        rank = _PROFILE_RANK.get(profile, 0)
        allowed = {
            name
            for name, spec in self._specs.items()
            if spec.category != "desktop" and _PROFILE_RANK.get(spec.min_profile, 99) <= rank
        }
        if desktop_policy_store is not None:
            policy = desktop_policy_store.load()
            allow_view, allow_control = desktop_tool_permissions(
                policy, client_id, profile, emergency_stopped=False
            )
            if allow_view:
                allowed.update(DESKTOP_VIEW_TOOLS)
            if allow_control:
                allowed.update(DESKTOP_CONTROL_TOOLS)
        for grant in execution.active_temporary_grants(client_id):
            for tool_name in grant.get("tool_names", ()):
                if tool_name in self._specs and self._specs[tool_name].category != "desktop":
                    allowed.add(tool_name)
        tool_pol = execution.client_tool_policy(client_id)
        denied = set(tool_pol.get("denied_tools", ()))
        only = set(tool_pol.get("allowed_tools_only", ()))
        if "*" in denied:
            return BASIC_TOOLS
        if only:
            allowed = (allowed & only) | set(BASIC_TOOLS)
        if denied:
            allowed -= (denied - set(BASIC_TOOLS))
        # Full access, wildcards and temporary grants must never grant review by default.
        if (profile not in ("allowlist", "full") or not {CODEX_REVIEW, WS_READ} <= only
                or WS_READ not in allowed):
            allowed.discard(CODEX_REVIEW)
        return frozenset(allowed)

    def authorize_call(
        self,
        tool_name: str,
        store: OAuthStore | None,
        principal: Any,
        execution: ExecutionApprovals | None,
        *,
        desktop_policy_store: DesktopPolicyStore | None = None,
    ) -> str:
        """Verify live authorization at call time or post-queue dispatch."""
        if execution is not None and execution.emergency_stopped():
            raise PermissionError("Emergency stop is active")
        allowed = self.allowed_tools(
            store, principal, execution, desktop_policy_store=desktop_policy_store
        )
        if tool_name not in self._specs or tool_name not in allowed:
            raise PermissionError("OAuth client is not authorized to request execution")
        client_id = getattr(principal, "client_id", None)
        if not isinstance(client_id, str) or not client_id:
            raise PermissionError("Missing OAuth client identity")
        return client_id


DEFAULT_REGISTRY = ToolRegistry()
