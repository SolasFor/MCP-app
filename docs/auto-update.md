# MCP App updater and offline release process

This document is the current source of truth for updater trust and release signing. Production baseline: **v1.2.2**, published 2026-12-01; final Build `46756156153`, transport checks `46756156242`, and offline publication run `46764564406` succeeded. The first migration from v1.2.1 is manual; see section 3.

## 1. Trust model

- The updater uses the owner-pinned Ed25519 root mcpapp-ed25519-c5b9470032d03c5dab38889a.
- Public key metadata is committed in docs/releases/ed25519-public-key.json and pinned in app/updater/trust.py.
- Authenticode is not required for MCP App updater trust. Windows SmartScreen and publisher reputation are separate; unsigned EXE/installer files can still produce Windows warnings.
- Every in-app update requires a canonical schema-v2 manifest, detached Ed25519 signature, SHA-256 and size checks, a valid non-revoked key, a fresh manifest, exact version/tag matching and anti-downgrade checks.
- Manifest validity defaults to **90 days** (`DEFAULT_MANIFEST_LIFETIME_DAYS`) and is capped at **180 days** (`MAX_MANIFEST_LIFETIME_DAYS`). Fresh update requests reject expired manifests fail-closed with `UpdateBlockReason.MANIFEST_EXPIRED` (no expiry bypass) and surface a manual fallback link to the official GitHub Releases page. An already-started transaction may still use its signed exact-source manifest for rollback/recovery after expiry; revoked keys, unknown keys, and >180-day intervals are always rejected.
  - **Rationale**: MCP App checks on demand or, with explicit consent, once at startup. There is no periodic polling. A single maintainer signs manifests offline. A 14-day window caused routine monthly/quarterly manual checks to fail unnecessarily, whereas 90 days (180 days max) remains practical for desktop manual updates while still bounding replay/freeze attacks and keeping expiry strictly fail-closed.
  - **Post-90-day manifest refresh without rebuild**: After the 90-day validity window expires on an already-published release `vX.Y.Z`, the owner may refresh ONLY `update-manifest.json`, `update-manifest.json.sig`, `release-manifest-refresh.json`, and `SHA256SUMS.txt` using `tools/prepare_offline_release.ps1 -RefreshReleaseTag vX.Y.Z` (`tools/offline_release.py refresh-sign` / `refresh-verify`) and `.github/workflows/release-offline.yml` (`mode=refresh_manifest`). The refresh flow verifies the prior signed manifest (rejecting revoked/unknown keys), binds cryptographically to the exact published binaries on GitHub Releases (`MCPApp-Setup-X.Y.Z.exe`, `MCPApp-X.Y.Z-portable.zip`, `SBOM.cdx.json`), keeps `version`, `min_supported_version`, `changelog`, and artifact digests/sizes immutable, and asserts asset IDs/SHA-256 of immutable binaries remain untouched.
- No unsigned manifest or unsigned update package may authorize in-app installation. Missing/invalid trust falls back to the official release page for manual installation.

### About and updates

In Settings > Updates, the installed version and project address appear alongside update controls. Existing links to the About settings section open Updates.

### Optional startup check

**Settings → Updates → Automatically check for updates** (Russian: **Настройки → Обновления → Автопроверка обновлений**) is off by default. Only the new boolean `update_check_on_startup` enables it. The retired `update_auto_check`, `update_auto_download` and `update_auto_install` flags remain disabled, even on upgrade.

- Starting with the next GUI launch, a single timer waits four seconds. Manual checks and downloads take precedence. Opting out or quitting cancels the pending check and stops any further metadata requests once the current request returns.
- The app checks at most once per 24 hours automatically, using `updates/state.json:last_check_at` across launches. A normal manual check resets this interval but is never constrained by it. The automatic attempt is recorded *before* the first request, even if offline. If the timestamp cannot be saved, no request is made. No polling or same-session retries.
- Only the official stable GitHub release metadata, manifest and signature are requested, without account credentials or user content. A notice appears only for a verified newer version. Failed or unverified automatic checks are silent; the existing explicit check still provides diagnostics and the manual GitHub fallback.
- No update binary, rollback asset or helper is downloaded, prepared or launched by this check. The user must explicitly choose **Update**, subject to all existing trust and runtime checks.

## 2. Update and rollback

### Installed

- On explicit Update, the app verifies the current release's detached signature and downloads both the signed rollback installer and the signed target/rollback Portable ZIP assets.
- The installer is verified by the signed manifest's hash/size. The Portable ZIPs authenticate both the source out-of-tree recovery runtime (`MCPApp.exe` + complete `_internal/` tree) and the Installed source/target directories (`verify_installed_runtime_files`, `verify_installed_runtime_from_zip`), rejecting modified executables, modified `_internal/` files, `.exe.local` DotLocal redirection, and unexpected executables/DLLs/scripts anywhere outside verified `_internal/` (except `MCPApp.exe` and `unins000.exe` at root).
- Before running any binary inside the Installed folder, the out-of-tree helper verifies the source runtime using its own verified version (`__version__`) and the signed rollback bundle without executing `install_dir\MCPApp.exe`. After running the target installer and before executing target `--selftest` or restarting the GUI, the helper verifies the new Installed runtime against the signed target Portable ZIP (`verify_installed_runtime_from_zip`); failures immediately roll back without executing unverified target binaries.
- Before launching the helper, under `.updater.lock`, the app copies and verifies the out-of-tree runtime outside the installation directory, cleans stale non-live `helper_run` entries, restricts the helper directory ACL, writes `plan.json`, and registers a temporary `HKCU Run` recovery entry. Handoff, `try_handoff_to_out_of_tree_recovery`, and `cleanup_stale_helper_runs_under_lock` coordinate via `.updater.lock` and live-handoff checks so concurrent startup does not spawn duplicate recovery processes or remove an active handoff/`Run` entry.
- If power is lost while the installer is changing the installation, the out-of-tree helper can restore the exact source version even if the installation directory is missing. It removes the Run entry after terminal recovery.

### Portable

- On explicit Update, the app verifies and caches the exact signed source Portable ZIP and derives a complete file hash map.
- The full source installation tree is verified before handoff. The out-of-tree helper re-verifies the source and target trees before swap, rollback and post-rollback self-test.
- The temporary HKCU Run helper can resume recovery after power loss between either directory rename, including when the installation directory is absent. Recovery is idempotent and refuses extra, missing, changed or reparse-point files.
- The helper does not automatically launch the GUI after recovery; normal app startup preferences remain respected.
- These caches and transaction files are part of the existing update rollback contract, not a new user backup feature.

## 3. First migration

Published v1.2.2 is the first release containing the pinned Ed25519 root and schema-v2 trust. Version v1.2.1 does not contain this trust chain, so the first transition from v1.2.1 to v1.2.2 **must be installed manually** from the official [GitHub Release](https://github.com/SolasFor/MCP-app/releases/tag/v1.2.2). Verify the official repository and the release `SHA256SUMS.txt`; Windows may show SmartScreen because the EXE/installer is not Authenticode-signed.

After v1.2.2 is installed, subsequent signed updates can be checked, downloaded and applied from inside MCP App after explicit user actions. There is no periodic polling or background download. Unsigned manifests and packages remain blocked.

## 4. Offline release approval

GitHub Actions Build creates and tests an unsigned candidate artifact named MCPApp-X.Y.Z. It does not publish a Release.

1. Manually dispatch MCP transport checks on the exact main commit, require full SUCCESS, then manually dispatch the official Build workflow on that same commit. Build verifies exact-revision CI evidence before packaging and running installer acceptance.
2. On a clean local checkout of that same commit, run:
   tools/prepare_offline_release.ps1 -RunId RUN_ID -ArtifactId ARTIFACT_ID
3. The helper downloads the exact GitHub Actions artifact. tools/download_ci_artifact.py verifies the server-provided archive SHA-256 digest, size, run ID and commit before saving the archive.
4. tools/offline_release.py sign independently validates the official repository, workflow path, run, artifact ID/name/digest, commit, exact archive contents and self-test. It asks the owner to type SIGN, then prompts locally for the encrypted PKCS8 passphrase.
5. The helper writes release-approval.json, approval.b64.txt and provenance.json under %LOCALAPPDATA%\\MCPAppReleaseApprovals. The private key never enters CI, GitHub Secrets, the repository or chat.
6. In GitHub Actions, run Publish offline-approved release with the same run ID, artifact ID and the contents of approval.b64.txt; first set publish=false. Review the verification output.
7. Only after explicit owner authorization, run the workflow again with publish=true and approve the protected release environment. The workflow re-downloads and verifies the exact artifact and approval before creating and publishing the Release.

The offline workflow is the only supported publication path. The local helper only prepares a public approval; it never creates or publishes a GitHub Release. Do not bypass the workflow or publish without explicit owner authorization.

## 5. Key custody, rotation and revocation

- The encrypted private PKCS8 key stays outside the repository at `%LOCALAPPDATA%\MCPAppSigning\mcpapp-update-private.pem`. Keep its passphrase separately and preserve a secure offline copy.
- Never commit, upload or paste the private PEM or passphrase. Do not put the key in CI variables, GitHub Secrets or process arguments.
- For planned rotation, add the new public root with a validity window while retaining the old root. Ship an application version that trusts both roots before signing releases with the new key. Revoke the old key only after supported installations have migrated.
- **Revocation limitation in already-released binaries**: `PRODUCTION_REVOKED_KEY_IDS` is compiled/embedded statically inside `app/updater/trust.py` of each build; there is no online CRL/OCSP endpoint. Consequently, an already-installed binary cannot learn that its pinned key was compromised after release until the user installs a newer build with updated `PRODUCTION_REVOKED_KEY_IDS`. Mitigations: (1) the private key is encrypted PKCS8 kept offline on the owner's workstation and never stored in CI/GitHub; (2) download origins are pinned to `SolasFor/MCP-app` on official GitHub HTTPS hosts; (3) planned rotation uses overlapping dual-root bridge releases; (4) emergency key compromise blocks both new updates and rollbacks once the replacement build is installed, with manual reinstall from the official GitHub Release serving as the recovery path.
- Fixture/test keys must never be added to production trust roots.

## 6. Two-consecutive Ed25519-signed Windows builds acceptance plan (executed for v1.2.2)

To validate real Windows 10/11 Installed and Portable upgrades, rollbacks, and power-loss recovery end-to-end **without** publishing fake public releases and **without** pinning test keys in production code:

1. **Test builds with an ephemeral test key (isolated local/disposable CI artifacts only)**:
   - Use an ephemeral in-memory/temp Ed25519 key pair (NEVER the owner's production key, and NEVER committed to `main` or `app/updater/trust.py` on release commits).
   - Build two consecutive Windows builds (`build A`, e.g. `1.2.2-test1` -> `build B`, e.g. `1.2.2-test2` on a disposable local test branch with `TrustPolicy` pointing to the ephemeral test public key, plus Inno Setup `Setup.exe` + `portable.zip` + signed `update-manifest.json` + `.sig`). Serve them via a local test HTTP server / `open_url` + `fetch_bytes` harness (never publishing to GitHub Releases).
2. **Installed scenario (isolated `LOCALAPPDATA` / `APPDATA`)**:
   - Install build A silently (`/VERYSILENT /CURRENTUSER /DIR=<isolated>`). Run `--selftest` and `--headless` (`/health == 200`, `/mcp == 401`).
   - Trigger explicit Check -> Update to build B: verify rollback cache downloads both signed `MCPApp-Setup-A.exe` and `MCPApp-A-portable.zip`, verifies out-of-tree `helper_run/<tx_id>/runtime`, registers temporary `HKCU\...\Run\MCPAppUpdaterRecovery`, launches helper, upgrades cleanly to build B, verifies `--version`/`--selftest`/`--headless`, cleans up `HKCU Run`, and preserves `token.json`/`settings.json`/`secrets.vault.enc`.
   - Repeat with a deliberately broken build B (or failing post-install check): verify automatic rollback to build A, `verify_installed_runtime_files` hash check before executing A, `ROLLED_BACK` state, and removal of `MCPAppUpdaterRecovery`.
   - Simulate power loss during Installed update by deleting/truncating `install_dir` while `state.json` has `INSTALLING`/`ROLLING_BACK` and invoking `helper_run/<tx_id>/runtime/MCPApp.exe --recover-update`: verify missing `install_dir` is recreated cleanly and `MCPAppUpdaterRecovery` is removed.
3. **Portable scenario (isolated temp directory)**:
   - Extract signed build A `portable.zip` (including `LICENSE` and `licenses-and-source/`). Verify `detect_install_environment` returns `portable` with zero block reasons.
   - Upgrade A -> B cleanly via out-of-tree helper; verify `COMMITTED`, `highest_seen_version == B`, old backup removed, `MCPAppUpdaterRecovery` removed, user data untouched.
   - Simulate failed post-swap verification -> verify automatic rollback to A + post-rollback `verify_portable_source`.
   - Simulate power loss at **both** Portable rename boundaries (state `BACKING_UP`/`SWAPPING`/`ROLLING_BACK` with `install_dir` missing and `.displaced` present/absent) by invoking `helper_run/<tx_id>/runtime/MCPApp.exe --recover-update`: verify idempotent recovery across repeated interruptions, preservation of normal `MCPApp` autostart setting, and refusal to launch GUI if recovery fails/blocks.
4. **Clean up**: delete all temporary test branches/builds/registry entries and confirm `PRODUCTION_TRUST_ROOTS` contains only `mcpapp-ed25519-c5b9470032d03c5dab38889a`.

## 7. Release gates for future versions

For each future release, repeat the applicable checks against the exact candidate and record evidence in versioned compliance/acceptance documents:
- Full unit/integration/static/license/dependency checks pass.
- GitHub Build CI passes on the exact release commit.
- Installed and Portable update, rollback and interrupted-transaction recovery are tested on Windows 10/11.
- Power-loss recovery is tested at both Portable rename boundaries and with a missing installation directory.
- Release compliance (`docs/releases/vX.Y.Z-compliance.md`) and updater acceptance (`docs/releases/vX.Y.Z-updater-acceptance.md`) documents are `VERIFIED`.
- The owner explicitly authorizes publication through the protected `release` environment workflow (`publish=false` dry-run first, then `publish=true`).

N08 remains out of scope until separately authorized. v1.2.2 is already published; the gate above applies to future versions, not as a claim that the v1.2.2 publication is still pending.
