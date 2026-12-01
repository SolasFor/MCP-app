[CmdletBinding(DefaultParameterSetName = 'Release')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Release')][ValidatePattern('^[0-9]+$')][string]$RunId,
    [Parameter(Mandatory = $true, ParameterSetName = 'Release')][ValidatePattern('^[0-9]+$')][string]$ArtifactId,
    [Parameter(Mandatory = $true, ParameterSetName = 'Refresh')][ValidatePattern('^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')][string]$RefreshReleaseTag,
    [string]$SigningKeyFile = "$env:LOCALAPPDATA\MCPAppSigning\mcpapp-update-private.pem",
    [string]$OutputDirectory = "$env:LOCALAPPDATA\MCPAppReleaseApprovals"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $Root
$Repo = "SolasFor/MCP-app"
$Python = Join-Path $Root ".venv\Scripts\python.exe"

function Invoke-Checked([string]$Program, [string[]]$Arguments, [string]$Description) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Description failed (exit code $LASTEXITCODE)" }
}

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw "GitHub CLI (gh) is required" }
if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw "Project virtual environment is missing" }
if (-not (Test-Path -LiteralPath $SigningKeyFile -PathType Leaf)) { throw "Encrypted owner signing key not found" }
if ([IO.Path]::GetFullPath($SigningKeyFile).StartsWith($Root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Signing key must remain outside the repository"
}
$GitStatus = @(git status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0) { throw "Cannot inspect git status" }
if ($GitStatus.Count -gt 0) { throw "Working tree must be completely clean before signing" }
$HeadShaRaw = git rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or -not $HeadShaRaw) { throw "Cannot resolve HEAD" }
$HeadSha = ([string]$HeadShaRaw).Trim()

$Public = Get-Content -LiteralPath (Join-Path $Root "docs/releases/ed25519-public-key.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$KeyId = [string]$Public.key_id
if (-not $KeyId.StartsWith("mcpapp-ed25519-")) { throw "Unexpected pinned Ed25519 key ID" }

if ($PSCmdlet.ParameterSetName -eq 'Refresh') {
    $Stamp = [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssZ")
    $Out = [IO.Path]::GetFullPath((Join-Path $OutputDirectory "refresh-$RefreshReleaseTag-$Stamp"))
    if ($Out.Equals($Root, [StringComparison]::OrdinalIgnoreCase) -or
        $Out.StartsWith($Root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Approval output must remain outside the source repository"
    }
    if (Test-Path -LiteralPath $Out) { throw "Approval output already exists; refusing to overwrite" }

    $WorkDir = Join-Path ([IO.Path]::GetTempPath()) ("mcpapp-offline-refresh-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    try {
        $RefreshTemp = Join-Path $WorkDir "release-manifest-refresh.json"
        Invoke-Checked $Python @(
            "tools/offline_release.py", "refresh-sign", "--release-tag", $RefreshReleaseTag,
            "--approval", $RefreshTemp, "--signing-key-file", $SigningKeyFile, "--key-id", $KeyId
        ) "Owner-local Ed25519 manifest expiry refresh"

        New-Item -ItemType Directory -Force -Path $Out | Out-Null
        $RefreshOut = Join-Path $Out "release-manifest-refresh.json"
        Copy-Item -LiteralPath $RefreshTemp -Destination $RefreshOut
        $RefreshBytes = [IO.File]::ReadAllBytes($RefreshOut)
        $RefreshB64 = [Convert]::ToBase64String($RefreshBytes)
        if ($RefreshB64.Length -gt 65000) { throw "Refresh approval is too large for the GitHub workflow input" }
        [IO.File]::WriteAllText(
            (Join-Path $Out "refresh.b64.txt"), $RefreshB64,
            [Text.UTF8Encoding]::new($false)
        )
        [ordered]@{
            repository = $Repo
            mode = "refresh_manifest"
            release_tag = $RefreshReleaseTag
            key_id = $KeyId
            refresh_sha256 = (Get-FileHash -LiteralPath $RefreshOut -Algorithm SHA256).Hash.ToLowerInvariant()
            signed_at_utc = [DateTime]::UtcNow.ToString("o")
            publish = $false
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Out "provenance.json") -Encoding UTF8
        Write-Host "Public manifest refresh prepared: $Out" -ForegroundColor Green
        Write-Host "No GitHub Release assets were modified."
        Write-Host "Use Actions -> Publish offline-approved release -> Run workflow on main."
        Write-Host "Set mode=refresh_manifest, release_tag=$RefreshReleaseTag, approval_b64 from refresh.b64.txt, and publish=false first."
        Write-Host "Only set publish=true after reviewing the verified output and approving the release environment."
    } finally {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    return
}

$VersionMatch = [regex]::Match((Get-Content "app/__init__.py" -Raw -Encoding UTF8), '__version__\s*=\s*"([^"]+)"')
if (-not $VersionMatch.Success) { throw "Cannot read application version" }
$Version = $VersionMatch.Groups[1].Value
$ArtifactName = "MCPApp-$Version"

$RunJson = gh run view $RunId --repo $Repo --json headSha,headBranch,event,status,conclusion,workflowName
if ($LASTEXITCODE -ne 0) { throw "Cannot inspect GitHub Actions run $RunId" }
$Run = $RunJson | ConvertFrom-Json
if ($Run.workflowName -ne "Build" -or $Run.headBranch -ne "main" -or
    $Run.event -notin @("push", "workflow_dispatch") -or $Run.status -ne "completed" -or
    $Run.conclusion -ne "success" -or $Run.headSha -ne $HeadSha) {
    throw "Only a successful official main Build run for the exact clean local HEAD may be signed"
}

$Out = [IO.Path]::GetFullPath((Join-Path $OutputDirectory "$Version-$RunId"))
if ($Out.Equals($Root, [StringComparison]::OrdinalIgnoreCase) -or
    $Out.StartsWith($Root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Approval output must remain outside the source repository"
}
if (Test-Path -LiteralPath $Out) { throw "Approval output already exists; refusing to overwrite" }

$WorkDir = Join-Path ([IO.Path]::GetTempPath()) ("mcpapp-offline-sign-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
try {
    $Archive = Join-Path $WorkDir "candidate.zip"
    Invoke-Checked $Python @(
        "tools/download_ci_artifact.py", "--run-id", $RunId, "--artifact-id", $ArtifactId,
        "--repo", $Repo, "--artifact-name", $ArtifactName, "--head-sha", $HeadSha,
        "--archive-output", $Archive
    ) "Download exact CI artifact and verify GitHub archive digest"

    $ApprovalTemp = Join-Path $WorkDir "release-approval.json"
    Invoke-Checked $Python @(
        "tools/offline_release.py", "sign", "--archive", $Archive, "--run-id", $RunId,
        "--artifact-id", $ArtifactId, "--approval", $ApprovalTemp,
        "--signing-key-file", $SigningKeyFile, "--key-id", $KeyId
    ) "Owner-local Ed25519 release approval"

    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    $Approval = Join-Path $Out "release-approval.json"
    Copy-Item -LiteralPath $ApprovalTemp -Destination $Approval
    $ApprovalBytes = [IO.File]::ReadAllBytes($Approval)
    $ApprovalB64 = [Convert]::ToBase64String($ApprovalBytes)
    if ($ApprovalB64.Length -gt 65000) { throw "Approval is too large for the GitHub workflow input" }
    [IO.File]::WriteAllText(
        (Join-Path $Out "approval.b64.txt"), $ApprovalB64,
        [Text.UTF8Encoding]::new($false)
    )
    [ordered]@{
        repository = $Repo
        version = $Version
        commit = $HeadSha
        build_run_id = $RunId
        artifact_id = $ArtifactId
        artifact_name = $ArtifactName
        archive_sha256 = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
        key_id = $KeyId
        approval_sha256 = (Get-FileHash -LiteralPath $Approval -Algorithm SHA256).Hash.ToLowerInvariant()
        signed_at_utc = [DateTime]::UtcNow.ToString("o")
        publish = $false
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Out "provenance.json") -Encoding UTF8
    Write-Host "Public release approval prepared: $Out" -ForegroundColor Green
    Write-Host "No GitHub Release was created or published."
    Write-Host "Use Actions -> Publish offline-approved release -> Run workflow on main."
    Write-Host "Set run_id=$RunId, artifact_id=$ArtifactId, approval_b64 from approval.b64.txt, and publish=false first."
    Write-Host "Only set publish=true after reviewing the verified output and approving the release environment."
} finally {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
