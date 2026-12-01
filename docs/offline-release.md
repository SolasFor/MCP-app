# Offline Ed25519 release gate

## Design

- `Build` (`.github/workflows/build.yml`) is a read-only candidate workflow: unit/integration checks, packaging, installer migration and uninstall acceptance. Neither a version tag nor a `Build` dispatch publishes anything.
- Owner signs an exact official `main` `Build` artifact (`MCPApp-X.Y.Z`). The artifact ID, run ID, repository, commit, version, SHA-256 digest and size are checked against GitHub Actions metadata. The archive is copied to ACL-restricted private staging before hashing and extraction. Only the expected files (`MCPApp-Setup-X.Y.Z.exe`, `MCPApp-X.Y.Z-portable.zip`, `SBOM.cdx.json`, `SHA256SUMS.txt`, `update-manifest.json`, `build/selftest.txt`) are extracted, never executed; CycloneDX SBOM component version is verified.
- Active policy in `app/updater/trust.py` pins owner root `mcpapp-ed25519-c5b9470032d03c5dab38889a` (`docs/releases/ed25519-public-key.json`), sets `PRODUCTION_REQUIRE_AUTHENTICODE = False`, and enforces `PRODUCTION_REQUIRE_MANIFEST_EXPIRY = True` (90-day default, 180-day maximum).
- The Ed25519 key signs both the canonical schema-v2 update manifest and a domain-separated approval of the complete artifact receipt (`tools/offline_release.py`). The release workflow (`.github/workflows/release-offline.yml`) downloads the exact artifact independently, verifies the owner's approval, signed manifest, hashes, sizes and portable ZIP structure, and regenerates `SHA256SUMS.txt`. No private key is placed in GitHub.
- The release workflow requires explicit owner dispatch (`github.actor` and `github.triggering_actor`) on `main` and explicit `publish=true`, a successful `verify` job, `VERIFIED` compliance/updater acceptance records (`docs/releases/vX.Y.Z-compliance.md` and `docs/releases/vX.Y.Z-updater-acceptance.md`), and protected `release` environment approval. The `publish` job repeats the artifact/approval check, creates a draft release by ID, verifies uploaded draft asset digests/sizes against the verified files, and publishes that exact draft ID only if no tag appeared mid-upload.
- The workflow does not claim Authenticode or Windows publisher trust. First transition from `v1.2.1` is manual.

## Owner procedure (for releasing v1.2.2+ after acceptance gates pass)

1. Review and merge a verified release candidate into `main`; wait for the successful `Build` run for the exact `main` commit and note its `RunId` and `ArtifactId`.
2. On a clean checkout of that exact commit, run the interactive wrapper (keeps public approval files separate from `%LOCALAPPDATA%\MCPAppSigning`):

```powershell
powershell -ExecutionPolicy Bypass -File tools\prepare_offline_release.ps1 -RunId RUN_ID -ArtifactId ARTIFACT_ID
```

3. `tools/download_ci_artifact.py` downloads and verifies the run status/conclusion/branch/workflow, artifact ID/digest/size, and commit SHA. `tools/offline_release.py sign` displays the receipt, asks you to type `SIGN`, and prompts locally for the encrypted PKCS8 passphrase. Public outputs (`release-approval.json`, `approval.b64.txt`, `provenance.json`) are written under `%LOCALAPPDATA%\MCPAppReleaseApprovals\<Version>-<RunId>\`. Never upload or paste the private PEM or passphrase.
4. In GitHub Actions, dispatch **Publish offline-approved release** on `main` with `run_id`, `artifact_id`, and the contents of `approval.b64.txt` — first with `publish=false` (dry-run verification).
5. Only after verifying `publish=false` output and ensuring all release/acceptance gates are `VERIFIED` and explicitly authorized by the owner, run the workflow again with `publish=true` and approve the `release` environment.

## Status / gates

- `PRODUCTION_TRUST_ROOTS` is pinned to `mcpapp-ed25519-c5b9470032d03c5dab38889a`; offline scripts and tests are verified locally with ephemeral test keys.
- GitHub `release` environment prerequisite: `SolasFor/MCP-app` is a public repository (GitHub Free supports Environments with required reviewers and branch protection), and currently has **0 configured environments**. Owner must create the `release` environment with required reviewer protection in GitHub Settings before running `publish=true`.
- Remaining release gates before `v1.2.2` publication: CI run on pushed branch, real `Setup.exe` Inno Setup build in Windows CI, live `publish=false` dry-run and real two-consecutive-build Installed/Portable acceptance tests.
- Do not generate a replacement production key, access the encrypted PEM remotely, enable unsigned updates, or start N08.
