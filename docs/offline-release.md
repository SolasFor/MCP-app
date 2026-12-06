# Offline Ed25519 release gate

## Design

- `Build` (`.github/workflows/build.yml`) is a read-only manual candidate workflow: `tools/require_transport_ci.py` verifies either a complete successful manual `MCP transport checks` (`transport-checks.yml`, 3-job CI workflow) run on the exact `main` SHA or an artifact-attested (`transport-ci-evidence`), tree-identical (`git merge-tree --write-tree base_sha pr_sha == HEAD^{tree}`) same-repo merged PR `MCP transport checks` run matching exact PR number and historical `base_sha` (requiring all non-skipped PR gates under `tools/ci_scope.py` and rejecting missing/skipped required installer or updater jobs, failing closed whenever exact tree/PR identity cannot be proven). Then `Build` packages, verifies and exercises clean installation, pinned previous-release migration and uninstall. Neither a version tag nor a `Build` dispatch publishes anything. Active GitHub Actions are consolidated into exactly three workflows (`transport-checks.yml`, `build.yml`, `release-offline.yml`) running Node 24-compatible `@v7` official actions.
- Owner signs an exact official `main` `Build` artifact (`MCPApp-X.Y.Z`). The artifact ID, run ID, repository, commit, version, SHA-256 digest and size are checked against GitHub Actions metadata. The archive is copied to ACL-restricted private staging before hashing and extraction. Only the expected files (`MCPApp-Setup-X.Y.Z.exe`, `MCPApp-X.Y.Z-portable.zip`, `SBOM.cdx.json`, `SHA256SUMS.txt`, `update-manifest.json`, `build/selftest.txt`) are extracted, never executed; CycloneDX SBOM component version is verified.
- Active policy in `app/updater/trust.py` pins owner root `mcpapp-ed25519-c5b9470032d03c5dab38889a` (`docs/releases/ed25519-public-key.json`), sets `PRODUCTION_REQUIRE_AUTHENTICODE = False`, and enforces `PRODUCTION_REQUIRE_MANIFEST_EXPIRY = True` (90-day default, 180-day maximum).
- The Ed25519 key signs both the canonical schema-v2 update manifest and a domain-separated approval of the complete artifact receipt (`tools/offline_release.py`). The release workflow (`.github/workflows/release-offline.yml`, `mode=release`) downloads the exact artifact independently, verifies the owner's approval, signed manifest, hashes, sizes and portable ZIP structure, and regenerates `SHA256SUMS.txt`. No private key is placed in GitHub.
- When a published release's 90-day manifest expires (`MANIFEST_EXPIRED`), the owner can refresh only its signed manifest window without rebuilding or replacing release binaries: `tools/prepare_offline_release.ps1 -RefreshReleaseTag vX.Y.Z` calls `tools/offline_release.py refresh-sign`, binding domain-separated approval `DOMAIN_REFRESH` to the exact published release tag/commit, prior signed manifest (rejecting revoked/unknown keys), and byte-for-byte SHA-256/size of `MCPApp-Setup-X.Y.Z.exe` and `MCPApp-X.Y.Z-portable.zip`. `.github/workflows/release-offline.yml` with `mode=refresh_manifest` replaces only `update-manifest.json`, `update-manifest.json.sig`, `release-manifest-refresh.json`, and `SHA256SUMS.txt`, and asserts that immutable binary/SBOM asset IDs and SHA-256 digests are unchanged.
- The release workflow requires explicit owner dispatch (`github.actor` and `github.triggering_actor`) on `main` and explicit `publish=true`, a successful `verify` job, `VERIFIED` compliance/updater acceptance records (`docs/releases/vX.Y.Z-compliance.md` and `docs/releases/vX.Y.Z-updater-acceptance.md` for `mode=release`), and protected `release` environment approval. The `publish` job repeats the verification immediately before creating/publishing assets.
- The workflow does not claim Authenticode or Windows publisher trust. First transition from `v1.2.1` is manual.

## Owner procedure (for future releases v1.2.3+ after acceptance gates pass)

1. Review and merge a verified release candidate into `main`. If `Build` reuses a same-repo PR `MCP transport checks` run, it requires the complete `Verify & Test (windows-latest)` job steps, all non-skipped PR jobs required by `tools/ci_scope.py` (`Windows Installer RC (windows-latest)` and `Signed Updater Acceptance (windows-latest)` inside `.github/workflows/transport-checks.yml`), and the run-bound `transport-ci-evidence` artifact matching the exact PR number, historical `base_sha`, and `git merge-tree --write-tree` candidate tree; whenever PR identity, historical `base_sha`, or tested tree cannot be proven unambiguously, dispatch `MCP transport checks` manually on the exact `main` commit (which runs all three jobs unconditionally). **Current `MCP App Release Signer` contract (`2d24f770`):** the separate desktop `MCP App Release Signer` (`%LOCALAPPDATA%\MCPAppReleaseSigner`) verifies `transport-checks.yml` via `tools/require_transport_ci.py` on exact main checkout (supporting verified PR `MCP transport checks` reuse when provenance matches, otherwise requiring manual `MCP transport checks` on exact `main`; `tools/prepare_offline_release.ps1` / `tools/offline_release.py` and `release-offline.yml` bind only to the verified `Build` artifact and do not re-query `transport-checks.yml`). Manually dispatch `Build` on that exact `main` commit, wait for Build SUCCESS, and note its `RunId` and `ArtifactId`. The shared installer acceptance script tests clean candidate install and pinned previous-release migration on disposable GitHub-hosted Windows runners. Update the previous installer SHA-256 and source commit pin before preparing versions beyond 1.2.5. Neither workflow publishes.
2. On a clean checkout of that exact commit, run the interactive wrapper (keeps public approval files separate from `%LOCALAPPDATA%\MCPAppSigning`):

```powershell
powershell -ExecutionPolicy Bypass -File tools\prepare_offline_release.ps1 -RunId RUN_ID -ArtifactId ARTIFACT_ID
```

3. `tools/download_ci_artifact.py` downloads and verifies the run status/conclusion/branch/workflow, artifact ID/digest/size, and commit SHA. `tools/offline_release.py sign` displays the receipt, asks you to type `SIGN`, and prompts locally for the encrypted PKCS8 passphrase. Public outputs (`release-approval.json`, `approval.b64.txt`, `provenance.json`) are written under `%LOCALAPPDATA%\MCPAppReleaseApprovals\<Version>-<RunId>`. Never upload or paste the private PEM or passphrase.
4. In GitHub Actions, dispatch **Publish offline-approved release** on `main` (`mode=release`) with `run_id`, `artifact_id`, and the contents of `approval.b64.txt` — first with `publish=false` (dry-run verification).
5. Only after the verify-only run succeeds, pass its numeric run ID as `verify_only_run_id` in the `publish=true` release dispatch. The workflow validates the prior run, exact main commit, owner identity, skipped publication job and the digest-bound receipt of every verified file (including the owner approval). The protected `release` environment still requires explicit owner approval.

### Refreshing an expired 90-day manifest (without rebuild)

```powershell
powershell -ExecutionPolicy Bypass -File tools\prepare_offline_release.ps1 -RefreshReleaseTag vX.Y.Z
```

Confirm with `REFRESH` + encrypted PEM passphrase, then dispatch **Publish offline-approved release** on `main` with `mode=refresh_manifest`, `release_tag=vX.Y.Z`, and `approval_b64` from `refresh.b64.txt` (`publish=false` first, then `publish=true`).

## Status / gates

- **Published baseline:** v1.2.2 is public at `https://github.com/SolasFor/MCP-app/releases/tag/v1.2.2`; tag and release target commit `ecb4840b2bfaf5be8e92b343510723a6b4f3d250`.
- Final main Build `46756156153` and transport checks `46756156242` succeeded. Verify-only run `46762370098` completed with `verify=success` and `publish=skipped`. Final publication run `46764564406` completed with both `verify` and `publish` SUCCESS.
- The protected `release` environment is configured for owner review and main-only deployment; the successful publish job demonstrates that the required environment gate was passed for v1.2.2.
- The release contains seven verified assets: Setup, Portable ZIP, `release-approval.json`, SBOM, `SHA256SUMS.txt`, signed `update-manifest.json`, and detached signature. Exact asset SHA-256 values are recorded in `docs/releases/v1.2.2-compliance.md`.
- First transition from v1.2.1 remains manual. Authenticode/publisher trust is not claimed; updater trust is Ed25519-only. Do not generate a replacement production key, access the encrypted PEM remotely, or enable unsigned updates.
- The same exact-candidate Build, owner-local signing, verify-only receipt and protected publication gates remain mandatory for future releases. N08–N11 remain out of scope without separate owner approval.

### Refresh failure recovery

The protected refresh job verifies the signed approval against the current published
release, downloads and hashes all previous mutable metadata, and stores
`refresh-metadata-backup` as a durable Actions artifact **before** replacing any
remote file. Only the four named metadata assets may be replaced. Installer,
Portable, SBOM and other immutable asset IDs, SHA-256 digests and sizes must stay
unchanged. On upload or post-upload verification failure the job reconciles the
old metadata bytes (including removing a newly added refresh receipt), retries
restoration up to three times and still reports a failed refresh.

GitHub release assets do not support a multi-file atomic transaction. During a
replacement or persistent outage clients may temporarily see missing or mismatched
metadata; strict signature checking rejects it. The durable backup is retained
for 30 days. If the runner is killed or automatic recovery fails, the owner
must download the `refresh-metadata-backup` artifact from the failed refresh run
into a new subdirectory of the local temporary directory, confirm no refresh is
running, and restore interactively from a reviewed checkout:

```powershell
.\.venv\Scripts\python.exe tools\refresh_release_assets.py restore --tag vX.Y.Z --backup "$env:TEMP\mcpapp-refresh-backup"
```

This verifies the original signed manifest, tag/commit, immutable asset identities
and backup digests before changing metadata. It requires the authenticated owner
and explicit RESTORE confirmation. Never restore an unrelated or untrusted backup.
No real published release is modified during the fault-injection tests.

### Isolated signed updater acceptance

The `Signed Updater Acceptance (windows-latest)` job in `.github/workflows/transport-checks.yml` (conditional by `tools/ci_scope.py` on PRs and unconditional on manual `workflow_dispatch`) builds two consecutive versions from a detached temporary worktree on a disposable GitHub-hosted Windows runner.
Only the test copy has a generated test trust root; never ship its binaries.
The workflow exercises actual frozen helper processes and Inno Setup, version/
selftest/headless health, user settings and OAuth preservation, tampered target
rejection, process termination at VERIFYING_NEW, and simulated interrupted
journal checkpoints including a missing Portable installation. Only the report
is uploaded; there is no publish job. These tests are not a physical power-loss
test or native Windows 10/11 desktop certification.

The acceptance and compliance records must reflect measured results, not merely
the existence of the test workflow. After release-related source changes, a new
successful main Build and new owner-local signature are mandatory. Old approvals
remain valid only for their original candidate and are never reused for a new commit.

### Source acceptance versus exact artifact acceptance

Source and RC evidence is committed before the final Build so the approved commit
does not change after signing. The final verification job independently checks
all seven output files, checksum inventory, SBOM version, Portable license and
native notices. A verify-only run creates a small release-preflight artifact
binding the exact candidate and its seven file hashes. A publish dispatch must
supply the ID of a successful owner-dispatched verify-only run on the same main
commit. Its publish job must have been skipped, and its unexpired receipt must
match the new verification exactly. The original cryptographic candidate
verification, VERIFIED source records, protected release environment and
reverification immediately before publication are retained. Documentation cannot
claim a future artifact has passed review merely by using VERIFIED.
