"""Conservative scope calculation for CI gates; manual dispatch always runs everything."""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ROOT_DOCS = frozenset({"AGENTS.md", "README.md", "ROADMAP.md", "CHANGELOG.md"})
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

_KNOWN_SAFE_EXTRA_PREFIXES = (
    ".agents/",
    ".vscode/",
)
_KNOWN_ROOT_META = frozenset({".gitignore", ".graphifyignore", ".gitattributes"})

# Explicit fail-closed allowlists for genuinely low-risk modules (`full=True`, no Installer/Updater needed).
# Any new/unknown module in `app/`, `app/core/`, `backend/`, `tools/`, or repo root defaults to FULL (installer+updater).
_LOW_RISK_APP_CORE = frozenset({
    "app/core/__init__.py",
    "app/core/admin_client.py",
    "app/core/cf_api.py",
    "app/core/connection_history.py",
    "app/core/diagnostics.py",
    "app/core/diagnostics_bundle.py",
    "app/core/domain_state.py",
    "app/core/edge_relay.py",
    "app/core/health.py",
    "app/core/netcheck.py",
    "app/core/network_watch.py",
    "app/core/proxy.py",
    "app/core/reconnect.py",
    "app/core/session_log_filter.py",
    "app/core/tunnel_log.py",
})

_LOW_RISK_TOOLS = frozenset({
    "tools/capture_n07_connections.py",
    "tools/capture_n07cd_ui.py",
    "tools/capture_ui_screenshots.py",
    "tools/live_desktop_smoke.py",
    "tools/mcp_probe.py",
})

_LOW_RISK_BACKEND = frozenset({
    "backend/__init__.py",
    "backend/auth_log_aggregator.py",
    "backend/monitoring.py",
    "backend/output_stream.py",
    "backend/desktop/__init__.py",
    "backend/desktop/backend_base.py",
    "backend/desktop/manager.py",
    "backend/desktop/models.py",
    "backend/desktop/png_codec.py",
    "backend/desktop/win32_backend.py",
    "backend/extensions/__init__.py",
    "backend/extensions/manager.py",
    "backend/extensions/models.py",
    "backend/extensions/sdk.py",
    "backend/gateway/__init__.py",
    "backend/gateway/client_configs.py",
    "backend/gateway/discovery.py",
    "backend/gateway/models.py",
    "backend/gateway/router.py",
    "backend/gateway/templates.py",
    "backend/gateway/upstream_client.py",
    "backend/remote/__init__.py",
    "backend/remote/discovery.py",
    "backend/remote/manager.py",
    "backend/remote/models.py",
    "backend/remote/onboarding.py",
    "backend/remote/ssh_client.py",
    "backend/servers/__init__.py",
    "backend/servers/manager.py",
    "backend/servers/models.py",
    "backend/servers/probes.py",
    "backend/servers/templates.py",
    "backend/tasks/__init__.py",
    "backend/tasks/errors.py",
    "backend/tasks/manager.py",
    "backend/tasks/models.py",
    "backend/workspaces/__init__.py",
    "backend/workspaces/compose_yaml.py",
    "backend/workspaces/discovery.py",
    "backend/workspaces/manager.py",
    "backend/workspaces/models.py",
})

# Modules that affect packaging/installer verification (not standalone updater flows unless listed below).
_INSTALLER_ONLY_BACKEND = frozenset({
    "backend/admin_api.py",
    "backend/backup.py",
    "backend/execution_audit.py",
    "backend/managed_servers.py",
    "backend/process_runner.py",
    "backend/security_audit.py",
    "backend/security_center.py",
    "backend/security_policy.py",
    "backend/transport_config.py",
    "backend/desktop/__init__.py",
    "backend/extensions/packaging.py",
    "backend/extensions/runtime.py",
    "backend/extensions/store.py",
    "backend/gateway/security.py",
    "backend/gateway/store.py",
    "backend/remote/host_keys.py",
    "backend/remote/store.py",
    "backend/servers/store.py",
    "backend/tasks/store.py",
    "backend/workspaces/git_ops.py",
    "backend/workspaces/history.py",
    "backend/workspaces/manifest_policy.py",
    "backend/workspaces/path_security.py",
    "backend/workspaces/server_links.py",
    "backend/workspaces/store.py",
})

_INSTALLER_TEST_MARKERS = (
    "packaging",
    "installer",
    "distribution",
    "sbom",
    "license",
    "ci_evidence",
    "local_qa_runner",
    "release_1_0_0",
    "windows_acl",
    "acl",
    "store",
    "migration",
)

_UPDATER_TEST_MARKERS = (
    "updater",
    "test_n02",
    "test_stage_b",
    "signed_acceptance",
    "release_preflight",
    "refresh_release",
    "release_dependency_lock",
    "offline_release",
    "ci_evidence",
    "local_qa_runner",
)

_UI_CRITICAL_MARKERS = (
    "updater",
    "acl",
    "startup",
    "bootstrap",
    "migrat",
    "secret",
    "token",
    "security",
)


@dataclass(frozen=True)
class CIScope:
    """Computed gate requirements for a checked-out tree or PR diff."""

    full: bool
    installer: bool
    updater: bool
    docs_only: bool
    reasons: tuple[str, ...] = ()


def _norm_path(raw: str) -> str:
    """Normalize repo-relative git path without stripping leading dots from dotfiles like `.github`."""
    path = (raw or "").strip().replace("\\", "/")
    while "//" in path:
        path = path.replace("//", "/")
    while path.startswith("./"):
        path = path[2:]
    while path.startswith("/"):
        path = path[1:]
    return path


def docs_only(paths: list[str]) -> bool:
    """Return True iff every non-empty changed path is purely documentation/screenshots."""
    clean = [_norm_path(p) for p in paths if _norm_path(p)]

    def allowed(path: str) -> bool:
        parts = PurePosixPath(path).parts
        if path in ROOT_DOCS:
            return True
        if len(parts) == 2 and parts[0] == "docs" and path.endswith(".md"):
            return True
        return (
            len(parts) >= 3
            and parts[:2] in (("docs", "archive"), ("docs", "screenshots"))
            and path.endswith((".md", ".png", ".jpg", ".jpeg", ".webp"))
        )

    return bool(clean) and all(allowed(path) for path in clean)


def _classify_path(path: str) -> tuple[bool, bool, str]:
    """Return `(need_installer, need_updater, reason)` for a normalized non-doc path.

    Defaults conservatively to `(True, True)` for any unknown or cross-cutting path.
    """
    if path in _KNOWN_ROOT_META or path.startswith(_KNOWN_SAFE_EXTRA_PREFIXES):
        return False, False, f"low_risk_meta:{path}"

    # UI files: low-risk unless path carries startup/security/updater/ACL markers.
    if path.startswith("app/ui/"):
        low = path.lower()
        if any(tok in low for tok in _UI_CRITICAL_MARKERS):
            return True, True, f"ui_critical:{path}"
        return False, False, f"ui:{path}"

    # Known tunnel helpers under app/core/tunnels/** are feature-scoped; new app/core/* require full gates.
    if path.startswith("app/core/tunnels/") or path in _LOW_RISK_APP_CORE:
        return False, False, f"core_feature:{path}"
    if path in _LOW_RISK_TOOLS:
        return False, False, f"dev_tool:{path}"
    if path in _LOW_RISK_BACKEND:
        return False, False, f"backend_feature:{path}"

    # Explicit packaging/store modules that require Windows Installer RC (not updater) unless matched below.
    if path in _INSTALLER_ONLY_BACKEND and not any(tok in path for tok in ("migration", "schema")):
        return True, False, f"installer_store:{path}"
    if path.startswith(("extensions_official/", "app/assets/", ".github/assets/")) or path == "LICENSE":
        return True, False, f"installer_asset:{path}"

    # Known backend/app_core store/migration/schema/config/secret paths keep historical RC coverage (and updater if critical).
    if path.startswith("backend/"):
        if path.startswith(("backend/oauth", "backend/tool_")) or path == "backend/server.py":
            return True, True, f"backend_security:{path}"
        parts = PurePosixPath(path).parts
        if len(parts) >= 3 and parts[1] in {"desktop", "extensions", "gateway", "remote", "servers", "tasks", "workspaces"}:
            name = parts[-1].lower()
            if "migration" in path or "schema" in path or "acl" in name or "startup" in name:
                return True, True, f"backend_critical:{path}"
            if Path(path).name == "store.py" or any(tok in name for tok in ("store", "secret", "config")):
                return True, False, f"installer_store:{path}"
        return True, True, f"backend_unknown_or_cross_cutting:{path}"

    if path.startswith("tests/"):
        low = path.lower()
        inst = any(tok in low for tok in _INSTALLER_TEST_MARKERS)
        upd = any(tok in low for tok in _UPDATER_TEST_MARKERS)
        if inst or upd:
            return inst, upd, f"ci_or_release_test:{path}"
        return False, False, f"unit_or_integration_test:{path}"

    # Everything else: root (`main.py`, `pyproject.toml`), `app/*.py`, `app/platform/**`, `app/updater/**`,
    # unknown `app/core/*`, unknown `tools/*`, `packaging/**`, `requirements/**`, `.github/workflows/**`, unknown dirs/dotfiles.
    return True, True, f"critical_or_unknown:{path}"


def compute_scope(paths: list[str], *, force_full: bool = False) -> CIScope:
    """Compute conservative CI scope from changed paths (`manual` forces all gates)."""
    if force_full:
        return CIScope(full=True, installer=True, updater=True, docs_only=False, reasons=("manual_dispatch",))
    cleaned = [_norm_path(p) for p in paths if _norm_path(p)]
    if not cleaned:
        return CIScope(
            full=True,
            installer=True,
            updater=True,
            docs_only=False,
            reasons=("empty_or_unknown_diff",),
        )
    if docs_only(cleaned):
        return CIScope(full=False, installer=False, updater=False, docs_only=True, reasons=("docs_only",))

    need_installer = False
    need_updater = False
    reasons: list[str] = ["source_or_test_changes"]

    for path in cleaned:
        if docs_only([path]):
            continue
        inst, upd, reason = _classify_path(path)
        if inst:
            need_installer = True
        if upd:
            need_updater = True
        if inst or upd:
            reasons.append(reason)

    return CIScope(
        full=True,
        installer=need_installer,
        updater=need_updater,
        docs_only=False,
        reasons=tuple(dict.fromkeys(reasons))[:20],
    )


def changed_paths_for_range(
    base_sha: str,
    head_sha: str,
    *,
    repo_root: Path | None = None,
) -> list[str]:
    """Return changed file paths between `base_sha` and `head_sha` with rename detection disabled."""
    if not _SHA_RE.fullmatch(base_sha or "") or not _SHA_RE.fullmatch(head_sha or ""):
        raise ValueError("Invalid SHA-1 range for CI scope calculation")
    raw = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base_sha, head_sha],
        cwd=str(repo_root) if repo_root is not None else None,
    )
    return [item for item in raw.decode("utf-8", errors="strict").split("\0") if item]


def main() -> None:
    if os.environ.get("CI_EVENT") == "pull_request":
        base = os.environ.get("CI_BASE_SHA", "")
        if not _SHA_RE.fullmatch(base):
            raise ValueError("Invalid PR base SHA")
        # Use the exact checked-out merge tree; disable rename detection to inspect both paths.
        subprocess.run(["git", "diff", "--check", base, "HEAD"], check=True)
        paths = changed_paths_for_range(base, os.environ.get("CI_HEAD_SHA", "") or subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True
        ).strip())
        scope = compute_scope(paths, force_full=False)
    else:
        scope = compute_scope([], force_full=True)

    print(
        f"CI scope: full={scope.full}, installer={scope.installer}, "
        f"updater={scope.updater}, docs_only={scope.docs_only} ({', '.join(scope.reasons)})"
    )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
        out.write(f"full={str(scope.full).lower()}\n")
        out.write(f"installer={str(scope.installer).lower()}\n")
        out.write(f"updater={str(scope.updater).lower()}\n")
        out.write(f"docs_only={str(scope.docs_only).lower()}\n")


if __name__ == "__main__":
    main()
