# MCP app - full Windows build.
#
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1 -Python "py -3.13"
#
# Steps: build venv -> pinned dependencies -> pinned cloudflared.exe (SHA-256 + vendor Authenticode)
#        -> icon/version -> PyInstaller -> selftest -> portable zip -> Setup.exe
#        -> unsigned CI candidate; owner signs the detached Ed25519 manifest offline.
#
# Messages are in English on purpose: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

param(
    [string]$Python = "python",   # interpreter for the build venv, e.g. "py -3.13" or a full path
    [switch]$SkipInstaller,       # do not build Setup.exe even if Inno Setup is installed
    [switch]$UpdateCloudflared    # re-download cloudflared.exe even if bin\cloudflared.exe exists
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" } }

$Version = (Select-String -Path "app\__init__.py" -Pattern '__version__\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
Write-Host "MCP app $Version" -ForegroundColor White

$Venv = Join-Path $Root ".venv-build"
$Py = Join-Path $Venv "Scripts\python.exe"
$Exe = Join-Path $Root "dist\MCPApp\MCPApp.exe"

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

if (Test-Path "requirements/runtime.lock") {
    Write-Host "Using requirements/runtime.lock (pinned versions)"
    & $Py -m pip install -r requirements/runtime.lock -r requirements/build.txt --quiet
} else {
    Write-Host "requirements/runtime.lock not found - installing latest versions from requirements/runtime.txt" -ForegroundColor Yellow
    & $Py -m pip install -r requirements/runtime.txt -r requirements/build.txt --quiet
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
    Remove-Item -Force $Cloudflared -ErrorAction SilentlyContinue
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
if (Test-Path $Report) {
    $ReportText = Get-Content $Report -Raw -Encoding UTF8
    $ReportText -split "`r?`n" | ForEach-Object { if ($_) { Write-Host "  $_" } }
}
if ($proc.ExitCode -ne 0 -or -not (Test-Path $Report) -or ($ReportText -notmatch "RESULT OK")) {
    throw "Selftest failed (exit code $($proc.ExitCode)). See build\selftest.txt"
}

# ------------------------------------------------------------------ 6. Windows publisher signature
Step "Unsigned CI candidate"
Write-Host "Candidate binaries and manifest remain unsigned. The owner must create the detached Ed25519 release approval offline before publication."

# ------------------------------------------------------------------ 7. portable zip (POSIX '/' entries)
Step "Portable zip"
$Zip = Join-Path $Root "dist\MCPApp-$Version-portable.zip"
if (Test-Path $Zip) { Remove-Item $Zip }
& $Py -c "import pathlib, sys, zipfile; root = pathlib.Path('dist/MCPApp'); zpath = pathlib.Path(sys.argv[1]); zf = zipfile.ZipFile(zpath, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9); [zf.write(p, 'MCPApp/' + p.relative_to(root).as_posix()) for p in sorted(root.rglob('*')) if p.is_file()]; zf.close()" "$Zip"
Check "Portable zip"
Write-Host $Zip

# ------------------------------------------------------------------ 8. installer
$Setup = Join-Path $Root "dist\MCPApp-Setup-$Version.exe"
if (Test-Path $Setup) { Remove-Item -Force $Setup }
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
if (Test-Path $ManifestPath) { Remove-Item -Force $ManifestPath }
if (Test-Path $ManifestSigPath) { Remove-Item -Force $ManifestSigPath }
if ((Test-Path $Setup) -and (Test-Path $Zip)) {
    $ManifestArgs = @("--version", $Version, "--min-supported", "1.2.2", "--installer", $Setup, "--portable", $Zip, "--output", $ManifestPath)
    & $Py tools\release_manifest.py @ManifestArgs
    Check "release_manifest.py"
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
