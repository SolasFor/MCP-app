# MCP app - full Windows build.
#
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1 -Python "py -3.13"
#
# Steps: build venv -> pinned dependencies -> pinned cloudflared.exe (SHA-256 + Authenticode)
#        -> icon/version -> PyInstaller -> selftest -> optional Authenticode signing
#        -> portable zip -> Setup.exe (if Inno Setup 6 is installed) -> SBOM + SHA256SUMS.
#
# Messages are in English on purpose: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

param(
    [string]$Python = "python",   # interpreter for the build venv, e.g. "py -3.13" or a full path
    [switch]$SigningOnly,       # sign and repackage an already verified local build
    [switch]$RequireTrustedRelease, # mandatory for public signed release builds
    [switch]$SkipInstaller,       # do not build Setup.exe even if Inno Setup is installed
    [switch]$UpdateCloudflared,   # re-download cloudflared.exe even if bin\cloudflared.exe exists
    [string]$SignCertPath = $env:MCP_SIGN_PFX_PATH,
    [string]$SignCertPassword = $env:MCP_SIGN_PFX_PASSWORD,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
if ($RequireTrustedRelease) {
    if (-not $SigningOnly -or $SkipInstaller -or -not $SignCertPath -or -not (Test-Path $SignCertPath) -or
        -not $env:MCPAPP_UPDATER_KEY_ID -or -not $env:MCPAPP_UPDATER_ED25519_PRIV_B64) {
        throw "Trusted release requires an authorized code-signing certificate and manifest signing credentials."
    }
}

if ($SigningOnly -and -not $RequireTrustedRelease) { throw "SigningOnly requires RequireTrustedRelease" }
$ManifestPrivateKey = $env:MCPAPP_UPDATER_ED25519_PRIV_B64
Remove-Item Env:MCPAPP_UPDATER_ED25519_PRIV_B64 -ErrorAction SilentlyContinue
Remove-Item Env:MCP_SIGN_PFX_PASSWORD -ErrorAction SilentlyContinue

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" } }

function Invoke-SignTool([string]$FilePath, [string]$PfxPath, [string]$Password, [string]$TsUrl) {
    if (-not $PfxPath -or -not (Test-Path $PfxPath)) { return $false }
    $signtool = (Get-Command "signtool.exe" -ErrorAction SilentlyContinue).Source
    if (-not $signtool) {
        $kits = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
        if ($kits) { $signtool = $kits.FullName }
    }
    if (-not $signtool) { throw "SignCertPath supplied, but signtool.exe was not found" }
    $args = @("sign", "/fd", "SHA256", "/f", $PfxPath)
    if ($Password) { $args += @("/p", $Password) }
    if ($TsUrl) { $args += @("/tr", $TsUrl, "/td", "SHA256") }
    $args += $FilePath
    & $signtool @args
    Check "signtool $FilePath"
    $sig = Get-AuthenticodeSignature $FilePath
    if ($sig.Status -ne "Valid") {
        throw "Authenticode verification failed for $FilePath ($($sig.Status))"
    }
    return $true
}

$Version = (Select-String -Path "app\__init__.py" -Pattern '__version__\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
Write-Host "MCP app $Version" -ForegroundColor White

$Venv = Join-Path $Root ".venv-build"
$Py = Join-Path $Venv "Scripts\python.exe"
$Exe = Join-Path $Root "dist\MCPApp\MCPApp.exe"

if (-not $SigningOnly) {
# ------------------------------------------------------------------ 1. venv
Step "Build environment (.venv-build)"
if (-not (Test-Path $Py)) {
    if (Test-Path -LiteralPath $Python) {
        $exe = $Python
        $rest = @()
    } else {
        $parts = $Python -split " "
        $exe = $parts[0]
        $rest = @()
        if ($parts.Length -gt 1) { $rest = $parts[1..($parts.Length - 1)] }
    }
    & $exe @rest -m venv $Venv
    Check "venv creation"
}
& $Py -c "import sys; print('Python', sys.version.split()[0])"
& $Py -m pip install --upgrade pip --quiet
Check "pip upgrade"

if (Test-Path "requirements.lock") {
    Write-Host "Using requirements.lock (pinned versions)"
    & $Py -m pip install -r requirements.lock -r requirements-build.txt --quiet
} else {
    Write-Host "requirements.lock not found - installing latest versions from requirements.txt" -ForegroundColor Yellow
    & $Py -m pip install -r requirements.txt -r requirements-build.txt --quiet
}
Check "dependency install"

# ------------------------------------------------------------------ 2. cloudflared (pinned + SHA-256 + Authenticode)
Step "cloudflared.exe"
$CfManifestPath = Join-Path $Root "packaging\cloudflared.json"
$CfManifest = Get-Content $CfManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$Cloudflared = Join-Path $Root "bin\cloudflared.exe"
$ExpectedSha = $CfManifest.sha256.ToLowerInvariant()
$NeedDownload = $UpdateCloudflared -or -not (Test-Path $Cloudflared)
if (-not $NeedDownload) {
    $CurrentSha = (Get-FileHash -Path $Cloudflared -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($CurrentSha -ne $ExpectedSha) {
        Write-Host "Existing bin\cloudflared.exe SHA-256 mismatch; re-downloading pinned version $($CfManifest.version)" -ForegroundColor Yellow
        $NeedDownload = $true
    }
}
if ($NeedDownload) {
    New-Item -ItemType Directory -Force -Path (Split-Path $Cloudflared) | Out-Null
    $Url = $CfManifest.url
    Write-Host "Downloading pinned cloudflared $($CfManifest.version) from $Url"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $Url -OutFile $Cloudflared -UseBasicParsing
}
$ActualSha = (Get-FileHash -Path $Cloudflared -Algorithm SHA256).Hash.ToLowerInvariant()
if ($ActualSha -ne $ExpectedSha) {
    Remove-Item -Force $Cloudflared -ErrorAction SilentlyContinue
    throw "bin\cloudflared.exe SHA-256 mismatch! Expected $ExpectedSha, got $ActualSha"
}
$Signature = Get-AuthenticodeSignature $Cloudflared
if ($Signature.Status -ne "Valid" -or $Signature.SignerCertificate.Subject -notmatch $CfManifest.signer_subject_pattern) {
    throw "bin\cloudflared.exe is not signed by $($CfManifest.signer_subject_pattern) ($($Signature.Status)). Delete it and run again."
}
& $Cloudflared --version
Check "cloudflared --version"

# ------------------------------------------------------------------ 3. icon + version resource
Step "Icon and version resource"
& $Py packaging\make_assets.py
Check "make_assets.py"

# ------------------------------------------------------------------ 4. PyInstaller
Step "PyInstaller"
if (Test-Path "dist\MCPApp") { Remove-Item -Recurse -Force "dist\MCPApp" }
& $Py -m PyInstaller packaging\mcp_app.spec --noconfirm --clean --distpath dist --workpath build\pyinstaller
Check "PyInstaller"

# Include legal texts in both portable and installed distributions.
Step "Check external Microsoft runtime boundary"
$UnexpectedCrt = Get-ChildItem (Join-Path $Root "dist\MCPApp") -Recurse -File | Where-Object { $_.Name -match '^(ucrtbase\.dll$|api-ms-win-|ext-ms-win-|msvcp140|vcruntime140|concrt140|vcomp140)' }
if ($UnexpectedCrt) { throw "Microsoft CRT DLL unexpectedly bundled: $($UnexpectedCrt.Name -join ', ')" }

Step "Distribution license notices"
$LegalDir = Join-Path $Root "dist\MCPApp\licenses-and-source"
& $Py tools\collect_distribution_notices.py
Check "collect_distribution_notices.py"
& $Py tools\native_distribution_provenance.py
Check "native_distribution_provenance.py"
Copy-Item -LiteralPath (Join-Path $LegalDir "LICENSE") -Destination (Join-Path $Root "dist\MCPApp\LICENSE")

# ------------------------------------------------------------------ 5. selftest
Step "Selftest of the built exe"
$Exe = Join-Path $Root "dist\MCPApp\MCPApp.exe"
$Report = Join-Path $Root "build\selftest.txt"
if (Test-Path $Report) { Remove-Item $Report }
$proc = Start-Process -FilePath $Exe -ArgumentList @("--selftest", "`"$Report`"") -Wait -PassThru -WindowStyle Hidden
if (Test-Path $Report) { Get-Content $Report -Encoding UTF8 | ForEach-Object { Write-Host "  $_" } }
if ($proc.ExitCode -ne 0) { throw "Selftest failed (exit code $($proc.ExitCode)). See build\selftest.txt" }

} else {
    if (-not (Test-Path $Py) -or -not (Test-Path $Exe)) {
        throw "Build and test the unsigned candidate before signing"
    }
}

# ------------------------------------------------------------------ 6. optional Authenticode (real cert only; never fake)
if (Invoke-SignTool -FilePath $Exe -PfxPath $SignCertPath -Password $SignCertPassword -TsUrl $TimestampUrl) {
    Write-Host "Signed $Exe with Authenticode certificate" -ForegroundColor Green
} else {
    Write-Host "No Authenticode certificate configured - building unsigned EXE (auto-update install stays disabled)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------ 7. portable zip
Step "Portable zip"
$Zip = Join-Path $Root "dist\MCPApp-$Version-portable.zip"
if (Test-Path $Zip) { Remove-Item $Zip }
Compress-Archive -Path "dist\MCPApp" -DestinationPath $Zip
Write-Host $Zip

# ------------------------------------------------------------------ 8. installer
$Setup = Join-Path $Root "dist\MCPApp-Setup-$Version.exe"
if (-not $SkipInstaller) {
    Step "Installer (Inno Setup 6)"
    $Iscc = (Get-Command "iscc.exe" -ErrorAction SilentlyContinue).Source
    if (-not $Iscc) {
        $candidates = @(
            "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
            "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
        )
        $Iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if ($Iscc) {
        & $Iscc "/DAppVersion=$Version" "packaging\installer.iss"
        Check "Inno Setup"
        if (Invoke-SignTool -FilePath $Setup -PfxPath $SignCertPath -Password $SignCertPassword -TsUrl $TimestampUrl) {
            Write-Host "Signed $Setup with Authenticode certificate" -ForegroundColor Green
        }
    } else {
        Write-Host "Inno Setup 6 not found - Setup.exe skipped. Install it: winget install --id JRSoftware.InnoSetup" -ForegroundColor Yellow
    }
}

# ------------------------------------------------------------------ 9. Update manifest, SBOM and SHA-256 checksums
Step "Update manifest, SBOM and SHA-256 checksums"
$SbomPath = Join-Path $Root "dist\SBOM.cdx.json"
& $Py tools\generate_sbom.py --output $SbomPath
Check "generate_sbom.py"

$ManifestPath = Join-Path $Root "dist\update-manifest.json"
$ManifestSigPath = Join-Path $Root "dist\update-manifest.json.sig"
if ((Test-Path $Setup) -and (Test-Path $Zip)) {
    $ManifestArgs = @("--version", $Version, "--installer", $Setup, "--portable", $Zip, "--output", $ManifestPath)
    if ($RequireTrustedRelease) {
        $Signer = Get-AuthenticodeSignature $Setup
        if ($Signer.Status -ne "Valid" -or -not $Signer.SignerCertificate) { throw "Installer signer unavailable" }
        $ManifestArgs += @("--require-production-signature", "--app-exe", $Exe, "--thumbprint", $Signer.SignerCertificate.Thumbprint)
    }
    try {
        if ($ManifestPrivateKey) { $env:MCPAPP_UPDATER_ED25519_PRIV_B64 = $ManifestPrivateKey }
        & $Py tools\release_manifest.py @ManifestArgs
        Check "release_manifest.py"
    } finally {
        Remove-Item Env:MCPAPP_UPDATER_ED25519_PRIV_B64 -ErrorAction SilentlyContinue
        $ManifestPrivateKey = $null
    }
}

if ($RequireTrustedRelease -and (-not (Test-Path $ManifestSigPath))) {
    throw "Detached release signature missing"
}
$HashTargets = @($Zip, $SbomPath)
if (Test-Path $ManifestPath) { $HashTargets += $ManifestPath }
if (Test-Path $ManifestSigPath) { $HashTargets += $ManifestSigPath }
if (Test-Path $Setup) { $HashTargets = @($Setup) + $HashTargets }
$SumLines = foreach ($file in $HashTargets) {
    $hash = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $(Split-Path $file -Leaf)"
}
$SumLines | Set-Content "dist\SHA256SUMS.txt" -Encoding ASCII

Step "Done"
Get-ChildItem dist -File | ForEach-Object { Write-Host ("  {0}  ({1:N1} MB)" -f $_.Name, ($_.Length / 1MB)) }
Write-Host "  dist\MCPApp\MCPApp.exe"
