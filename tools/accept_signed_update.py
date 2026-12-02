"""Real signed updater acceptance on an isolated, disposable Windows Actions runner.

Both test binaries are built from the reviewed source with a disposable public trust
root and distinct versions. Never publish these binaries or use the production key.
Only the textual evidence is uploaded. Exercise real process termination and
reproduce a missing-install checkpoint; this is not a physical power-loss test.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import psutil
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.platform import get_platform  # noqa: E402
from app.updater.helper import verify_updated_binary  # noqa: E402
from app.updater.models import UpdaterPersistentState, UpdateState, UpdateTransaction  # noqa: E402
from app.updater.recovery_startup import register_recovery_helper  # noqa: E402
from app.updater.staging import extract_verified_portable_zip  # noqa: E402
from tools.release_manifest import build_manifest_payload  # noqa: E402

SOURCE = "1.2.2"
TARGET = "1.2.3"
KEY_ID = "disposable-ci-acceptance"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def run(args: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None,
        timeout: int = 300) -> None:
    subprocess.run(args, cwd=cwd, env=env, timeout=timeout, check=True)


def build_pair(root: Path) -> dict[str, Path]:
    source = root / "source"
    run(["git", "worktree", "add", "--detach", str(source), "HEAD"])
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")
    trust = source / "app/updater/trust.py"
    code = trust.read_text(encoding="utf-8")
    start = code.index("PRODUCTION_TRUST_ROOTS: tuple[TrustRootKey, ...] = (")
    end = code.index("PRODUCTION_REVOKED_KEY_IDS:", start)
    trust.write_text(code[:start] + (
        'PRODUCTION_TRUST_ROOTS: tuple[TrustRootKey, ...] = (\n'
        f'    TrustRootKey("{KEY_ID}", "{public}", '
        'not_before="2020-01-01T00:00:00Z", not_after="2099-01-01T00:00:00Z"),\n)\n'
    ) + code[end:], encoding="utf-8")
    init = source / "app/__init__.py"
    original = init.read_text(encoding="utf-8")
    declared_versions = [v for v in (SOURCE, TARGET) if f'__version__ = "{v}"' in original]
    require(len(declared_versions) == 1, "Unexpected source version")
    results: dict[str, Path] = {}
    for version in (SOURCE, TARGET):
        init.write_text(original.replace(f'__version__ = "{declared_versions[0]}"', f'__version__ = "{version}"'), encoding="utf-8")
        # Only the disposable worktree is modified; no production compliance claim.
        doc = source / f"docs/releases/v{version}-compliance.md"
        doc.write_text("# TEST-ONLY build; not a distribution release\n", encoding="utf-8")
        print(f"Build disposable trust-root version {version}", flush=True)
        run(["pwsh", "-NoProfile", "-File", str(source / "packaging/build.ps1"), "-Python", sys.executable],
            cwd=source, timeout=1200)
        dest = root / version
        dest.mkdir()
        # Preserve the exact Python source for each disposable binary version.
        # The build worktree is rewritten for the next version.
        fixture_source = dest / "fixture-source"
        fixture_source.mkdir()
        for package in ("app", "backend"):
            shutil.copytree(source / package, fixture_source / package,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name in (f"MCPApp-Setup-{version}.exe", f"MCPApp-{version}-portable.zip"):
            shutil.copy2(source / "dist" / name, dest / name)
        manifest, raw = build_manifest_payload(
            version=version, installer_path=dest / f"MCPApp-Setup-{version}.exe",
            portable_path=dest / f"MCPApp-{version}-portable.zip",
            min_supported_version=SOURCE, require_authenticode=False,
        )
        require(manifest.version == version, "Manifest version mismatch")
        (dest / "update-manifest.json").write_bytes(raw)
        (dest / "update-manifest.json.sig").write_text(json.dumps({
            "key_id": KEY_ID, "signature_b64": base64.b64encode(key.sign(raw)).decode("ascii"),
        }), encoding="utf-8")
        results[version] = dest
    return results


def portable(bundle: Path) -> Path:
    return bundle / f"MCPApp-{bundle.name}-portable.zip"


def installer(bundle: Path) -> Path:
    return bundle / f"MCPApp-Setup-{bundle.name}.exe"


def install(bundle: Path, target: Path) -> None:
    run([str(installer(bundle)), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-",
         "/TASKS=", "/NOICONS", f"/DIR={target}"], timeout=180)


def verify_runtime(target: Path, version: str, data: Path) -> None:
    require(verify_updated_binary(target, version, data, timeout_s=40),
            f"Real binary version/selftest/headless check failed: {version}")


def prepare_case(root: Path, bundles: dict[str, Path], kind: str, scenario: str) -> tuple[Path, Path, Path, Path]:
    case = root / f"mcpapp_setup_test_{kind}_{scenario}"
    case.mkdir()
    profile = case / "profile"
    for name in ("Roaming", "Local"):
        (profile / name).mkdir(parents=True)
    os.environ["APPDATA"] = str(profile / "Roaming")
    os.environ["LOCALAPPDATA"] = str(profile / "Local")
    data = profile / "Roaming/MCPApp"
    updates = data / "updates"
    target = case / "MCPApp"
    old, new = bundles[SOURCE], bundles[TARGET]
    if kind == "portable":
        extract_verified_portable_zip(portable(old), target)
    else:
        install(old, target)
    verify_runtime(target, SOURCE, data)
    settings = Settings.load()
    settings.theme_mode = "light"
    settings.language = "en"
    settings.sidebar_collapsed = True
    settings.save()
    run([sys.executable, str(ROOT / "tools/release_upgrade_fixture.py"), "seed", str(profile),
         str(old / "fixture-source"), "--expected-version", SOURCE])
    (data / "acceptance-sentinel.txt").write_text("preserve-user-data", encoding="utf-8")
    cache = updates / "rollback"
    cache = (cache / "portable" if kind == "portable" else cache) / SOURCE
    shutil.copytree(old, cache)
    manifests = updates / "manifests" / TARGET
    manifests.mkdir(parents=True)
    for name in ("update-manifest.json", "update-manifest.json.sig"):
        shutil.copy2(new / name, manifests / name)
    downloads = updates / "downloads"
    downloads.mkdir()
    shutil.copy2(portable(new), downloads)
    shutil.copy2(installer(new), downloads)
    if kind == "portable":
        extract_verified_portable_zip(portable(new), updates / "staged" / TARGET)
    state_path = updates / "state.json"
    UpdaterPersistentState(highest_seen_version=SOURCE).save(state_path)
    for folder in (updates, updates / "helper_run"):
        folder.mkdir(exist_ok=True)
        require(get_platform().restrict_path_acl(folder, is_dir=True), f"ACL failed: {folder.name}")
    helper_dir = updates / "helper_run" / "acceptance"
    helper_dir.mkdir()
    runtime = helper_dir / "runtime"
    if kind == "portable":
        shutil.copytree(target, runtime)
    else:
        runtime.mkdir()
        shutil.copy2(target / "MCPApp.exe", runtime)
        shutil.copytree(target / "_internal", runtime / "_internal")
    require(get_platform().restrict_path_acl(helper_dir, is_dir=True), "Helper ACL failed")
    require(get_platform().restrict_path_acl(runtime, is_dir=True), "Runtime ACL failed")
    return profile, target, data, runtime / "MCPApp.exe"


def check_data(profile: Path, data: Path, source: Path, version: str) -> None:
    require((data / "acceptance-sentinel.txt").read_text(encoding="utf-8") == "preserve-user-data",
            "User data sentinel changed")
    cfg = Settings.load()
    require((cfg.theme_mode, cfg.language, cfg.sidebar_collapsed) == ("light", "en", True),
            "User settings changed")
    run([sys.executable, str(ROOT / "tools/release_upgrade_fixture.py"), "verify", str(profile),
         str(source), "--expected-version", version])


def launch_apply(helper: Path, data: Path, target: Path, kind: str, *, interrupt: bool = False) -> int:
    # Capture an actual process identity, then wait for that process to exit.
    parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        identity = get_platform().capture_process_identity(parent.pid)
        require(identity is not None, "Could not capture parent process identity")
    finally:
        parent.terminate()
        parent.wait(timeout=10)
    assert identity is not None
    token = secrets.token_urlsafe(32)
    plan = helper.parent.parent / "plan.json"
    plan.write_text(json.dumps({
        "tx_id": "acceptance", "install_type": kind, "install_dir": str(target),
        "target_version": TARGET, "expected_token": token, "issued_at": time.time(),
        "parent_identity": asdict(identity), "restart_gui": False,
    }), encoding="utf-8")
    require(get_platform().restrict_path_acl(plan, is_dir=False), "Plan ACL failed")
    register_recovery_helper(helper, data / "updates")
    env = {**os.environ, "MCP_UPDATER_HANDOFF_TOKEN": token, "__COMPAT_LAYER": "RunAsInvoker"}
    command = [str(helper), "--apply-update", "--plan", str(plan)]
    if not interrupt:
        return subprocess.run(command, env=env, timeout=300, check=False).returncode
    # Stop the actual frozen helper after swap/install is journaled, before it
    # completes verification. Terminate only that process and its descendants.
    state_path = data / "updates/state.json"
    proc = subprocess.Popen(command, env=env)
    reached = False
    try:
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline and proc.poll() is None:
            tx = UpdaterPersistentState.load(state_path).active_transaction
            if tx is not None and tx.state == UpdateState.VERIFYING_NEW:
                reached = True
                break
            time.sleep(0.03)
    finally:
        if proc.poll() is None:
            tree = psutil.Process(proc.pid).children(recursive=True)
            proc.kill()
            proc.wait(timeout=20)
            for child in reversed(tree):
                try:
                    child.kill()
                except psutil.NoSuchProcess:
                    pass
            _, alive = psutil.wait_procs(tree, timeout=20)
            require(not alive, "Interrupted helper descendants remain active")
    require(reached, "Did not reach actual VERIFYING_NEW checkpoint")
    tx = UpdaterPersistentState.load(state_path).active_transaction
    require(tx is not None and tx.state == UpdateState.VERIFYING_NEW,
            "Update completed or changed checkpoint before interruption")
    return proc.returncode


def clean_installed(target: Path) -> None:
    uninstaller = target / "unins000.exe"
    require(uninstaller.is_file(), "Missing test uninstaller")
    run([str(uninstaller), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"], timeout=180)


def test_case(root: Path, bundles: dict[str, Path], kind: str, scenario: str) -> dict[str, str]:
    profile, target, data, helper = prepare_case(root, bundles, kind, scenario)
    state_path = data / "updates/state.json"
    try:
        if scenario == "commit":
            code = launch_apply(helper, data, target, kind)
            state = UpdaterPersistentState.load(state_path)
            require(code == 0 and state.active_transaction is None and
                    (state.last_completed_tx or {}).get("state") == UpdateState.COMMITTED,
                    f"{kind} apply failed: exit={code}, state={state.to_dict()}")
            verify_runtime(target, TARGET, data)
            check_data(profile, data, bundles[TARGET] / "fixture-source", TARGET)
        elif scenario == "tamper":
            # Alter bytes without changing the target's advertised version or signing key.
            name = portable(bundles[TARGET]).name if kind == "portable" else installer(bundles[TARGET]).name
            artifact = data / "updates/downloads" / name
            with artifact.open("r+b") as f:
                first = f.read(1)
                f.seek(0)
                f.write(bytes([first[0] ^ 1]))
            code = launch_apply(helper, data, target, kind)
            require(code == 6, f"{kind} did not reject tampered target cleanly: {code}")
            verify_runtime(target, SOURCE, data)
            check_data(profile, data, bundles[SOURCE] / "fixture-source", SOURCE)
        elif scenario == "interrupted_process":
            code = launch_apply(helper, data, target, kind, interrupt=True)
            require(code != 0, "Interrupted helper unexpectedly succeeded")
            run([str(helper), "--recover-update"], timeout=300)
            state = UpdaterPersistentState.load(state_path)
            require(state.active_transaction is None and
                    (state.last_completed_tx or {}).get("state") == UpdateState.ROLLED_BACK,
                    f"{kind} interrupted process recovery failed: {state.to_dict()}")
            verify_runtime(target, SOURCE, data)
            check_data(profile, data, bundles[SOURCE] / "fixture-source", SOURCE)
        else:
            # Reproduce the durable checkpoint after the destructive operation.
            # Actual old/new binaries, exact signed caches and the real frozen recovery
            # CLI are used. No simulated success callback or mock installer.
            backup = target.parent / ".MCPApp-old-acceptance"
            if kind == "portable":
                target.rename(backup)
                state_name = UpdateState.SWAPPING
            else:
                install(bundles[TARGET], target)
                verify_runtime(target, TARGET, data)
                state_name = UpdateState.INSTALLING
            tx = UpdateTransaction(
                tx_id="acceptance", state=state_name, install_type=kind,  # type: ignore[arg-type]
                source_version=SOURCE, target_version=TARGET, install_dir=str(target),
                backup_dir=str(backup) if kind == "portable" else "",
                rollback_installer=str(data / "updates/rollback" / SOURCE / installer(bundles[SOURCE]).name)
                if kind == "installed" else "",
                data_dir=str(data), created_at=datetime.now(timezone.utc).isoformat(),
            )
            UpdaterPersistentState(highest_seen_version=TARGET, active_transaction=tx).save(state_path)
            register_recovery_helper(helper, data / "updates")
            run([str(helper), "--recover-update"], timeout=300)
            state = UpdaterPersistentState.load(state_path)
            require(state.active_transaction is None and
                    (state.last_completed_tx or {}).get("state") == UpdateState.ROLLED_BACK,
                    f"{kind} recovery failed: {state.to_dict()}")
            verify_runtime(target, SOURCE, data)
            check_data(profile, data, bundles[SOURCE] / "fixture-source", SOURCE)
        return {"mode": kind, "scenario": scenario, "result": "PASS"}
    finally:
        if kind == "installed":
            clean_installed(target)


def main() -> None:
    # This touches Inno's real AppId, the GUI mutex and HKCU Run. Never execute on
    # a developer/owner machine; only use a fresh GitHub-hosted Windows job.
    require(sys.platform == "win32" and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_TEMP"), "Requires disposable GitHub-hosted Windows runner")
    root = Path(tempfile.mkdtemp(prefix="mcpapp-signed-acceptance-", dir=os.environ["RUNNER_TEMP"]))
    report = Path(os.environ["RUNNER_TEMP"]) / "signed-updater-acceptance.json"
    evidence: dict = {"commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                      "tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip(),
                      "source": SOURCE,
                      "target": TARGET, "os": sys.getwindowsversion().build,
                      "test_root_only": True, "scenarios": []}
    try:
        bundles = build_pair(root)
        for kind in ("portable", "installed"):
            for scenario in ("commit", "tamper", "interrupted_process", "interrupted_checkpoint"):
                print(f"Real signed acceptance: {kind} / {scenario}", flush=True)
                result = test_case(root, bundles, kind, scenario)
                evidence["scenarios"].append(result)
                print(result, flush=True)
        evidence["status"] = "PASS"
    except BaseException:
        evidence["status"] = "FAIL"
        raise
    finally:
        report.write_text(json.dumps(evidence, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
