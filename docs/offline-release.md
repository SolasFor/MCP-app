# Offline Ed25519 release gate (local preparation, NOT activated)

## Design

- Build is a read-only candidate workflow: successful unit/integration checks, packaging, installer migration and uninstall acceptance. Neither a version tag nor a Build dispatch publishes anything.
- Owner signs an exact official main Build artifact. The artifact ID, run ID, repository, commit, version, SHA-256 digest and size are checked against GitHub Actions metadata. The archive is copied to private staging before hashing and extraction. Only the expected files are extracted, never executed.
- The Ed25519 key signs both the canonical update manifest and a domain-separated approval of the complete artifact receipt. The release workflow downloads the exact artifact independently, verifies the owner's approval, signed manifest, hashes, sizes and portable ZIP structure, and regenerates SHA256SUMS. No private key is placed in GitHub.
- The release workflow requires explicit owner dispatch on main and explicit publish=true, a successful verification job and VERIFIED compliance/updater acceptance records. The publish job repeats the artifact/approval check and compares uploaded draft asset digests before publishing. Configure the protected release environment before activation. Existing release/tag must not be overwritten.
- The workflow does not claim Authenticode or Windows publisher trust. First transition from v1.2.1 is manual.

## Future owner procedure (blocked until production acceptance)

1. Review and merge a verified release candidate; wait for the successful Build for the exact main commit. Save the original GitHub Actions artifact ZIP, without extracting or repacking it. Obtain the run ID and artifact ID from Actions.
2. In the clean checkout of that exact commit, run the following in an interactive local terminal, substituting the actual IDs and archive path. The key stays in the existing private directory.

```powershell
.\.venv\Scripts\python.exe tools\offline_release.py sign --archive "C:\path\candidate.zip" --run-id RUN_ID --artifact-id ARTIFACT_ID --approval "$env:LOCALAPPDATA\MCPAppSigning\release-approval.json" --signing-key-file "$env:LOCALAPPDATA\MCPAppSigning\mcpapp-update-private.pem" --key-id mcpapp-ed25519-c5b9470032d03c5dab38889a
```

3. Review the displayed receipt and type SIGN, then enter the key passphrase locally. Only the resulting release-approval.json is public. Encode that file for the workflow input; no PEM or passphrase may be uploaded.

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("$env:LOCALAPPDATA\MCPAppSigning\release-approval.json"))
```

4. Dispatch Publish offline-approved release with run_id, artifact_id and approval_b64, publish=false first. After independent acceptance and explicit owner release authorization, dispatch publish=true. Do not dispatch either step until the production key and policy are accepted.

## Status / blockers

- Production roots remain empty and Authenticode-required. The offline signer refuses to run until the explicitly reviewed Ed25519-only production policy is active.
- Four fixture-based offline release tests passed; combined updater suite passed 44 tests at the time of review. Actual historical artifact metadata schema verified via GitHub API; historical 104 MB archive download timed out at 80 seconds. Live workflow execution, actual production signing and release are NOT_RUN.
- Concurrent working-tree changes to recovery, manifest expiry and an alternate tag-based preparation script were observed during implementation. They are preserved, not silently accepted or included in the offline workflow commit. The alternate tag-based flow is incompatible with main-only artifact approval and must be reconciled before activation. Expiry/renewal policy and real Installed/Portable migration and interruption recovery remain release gates.
- Do not generate a replacement production key, access the encrypted PEM remotely, enable unsigned updates, or start N08.
