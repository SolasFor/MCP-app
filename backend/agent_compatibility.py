"""Explicit compatibility boundary for the legacy ACP task-bound cancellation protocol.

Keep provider-specific identity checks here. Unknown providers retain their existing
generic SDK contracts; never infer the special cancellation contract from user data.
"""
from __future__ import annotations


def requires_task_bound_cancel(provider: object) -> bool:
    return provider == "acp_connector"


def is_bound_cancel_source(source: object) -> bool:
    return source == "ext:acp_connector"


def is_bound_cancel_event_id(event_id: str) -> bool:
    return event_id.startswith("ext:acp_connector:")


def is_bound_cancel_action(action: object) -> bool:
    return action == "island_cancel_task"


def is_session_snapshot_widget(extension: object, widget: object) -> bool:
    return requires_task_bound_cancel(extension) and widget == "acp_sessions"
