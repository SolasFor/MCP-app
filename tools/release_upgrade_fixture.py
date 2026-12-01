"""Seed previous-version OAuth records and verify migration in an isolated release-test profile."""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
from pathlib import Path

ISSUER = "https://upgrade-fixture.invalid"
CLIENT = "release-upgrade-fixture"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("seed", "verify"))
    parser.add_argument("profile", type=Path)
    parser.add_argument("source_root", type=Path)
    parser.add_argument("--expected-version", required=True)
    args = parser.parse_args()
    profile = args.profile.resolve()
    # Refuse to touch the actual user's profile, even if invoked manually.
    if not profile.is_relative_to(Path(tempfile.gettempdir()).resolve()) or not any(p.startswith("mcpapp_setup_test_") for p in profile.parts) or profile.name != "profile":
        raise ValueError("Only an isolated release-test profile is supported")
    os.environ["APPDATA"] = str(profile / "Roaming")
    os.environ["LOCALAPPDATA"] = str(profile / "Local")
    sys.path.insert(0, str(args.source_root.resolve()))
    from mcp.server.auth.provider import AccessToken
    from mcp.shared.auth import OAuthClientInformationFull

    from app import __version__
    from app.core import token_store
    from backend.oauth_execution import ExecutionApprovals
    from backend.oauth_store import OAuthStore

    expected_version = args.expected_version
    if __version__ != expected_version:
        raise ValueError(f"Expected source version {expected_version}, got {__version__}")
    owner = token_store.load(strict=True)
    if not owner:
        raise ValueError("Missing synthetic owner token from initial installed run")
    fixture_access = hashlib.sha256(("isolated-upgrade-fixture/v1:" + owner).encode()).hexdigest()
    store = OAuthStore(profile / "Roaming/MCPApp/oauth/connections.sqlite3", ISSUER, ISSUER + "/mcp")
    store.bind_owner(owner)
    approvals = ExecutionApprovals(store)
    if args.mode == "seed":
        store.save_client(OAuthClientInformationFull(client_id=CLIENT, client_name="Upgrade fixture", redirect_uris=["http://127.0.0.1:3105/callback"], token_endpoint_auth_method="none"))
        store.mark_approved(CLIENT)
        approvals.set_client_profile(CLIENT, "allowlist")
        approvals.set_client_allowlist(CLIENT, windows="echo", hosts="fixture.invalid", ssh_commands="pwd")
        approvals.set_client_tool_policy(CLIENT, denied_tools=("oauth_windows_command",))
        store.save_token(AccessToken(token=fixture_access, client_id=CLIENT, scopes=["mcp"], expires_at=4102444800, resource=ISSUER + "/mcp"), "access", "fixture-family")
    assert store.get_client(CLIENT) is not None
    assert approvals.client_approved(CLIENT)
    assert approvals.profile_for(CLIENT) == "allowlist"
    allowlist = approvals.client_allowlist(CLIENT)
    assert allowlist is not None and "echo" in allowlist["windows"] and "fixture.invalid" in allowlist["hosts"] and "pwd" in allowlist["ssh_commands"]
    assert "oauth_windows_command" in approvals.client_tool_policy(CLIENT)["denied_tools"]
    assert store.get_token(fixture_access, "access") is not None
    print(f"{args.mode}: synthetic OAuth registration, token, approval and per-client policy verified using {__version__}")


if __name__ == "__main__":
    main()
