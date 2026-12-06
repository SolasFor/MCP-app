# Unified local-first QA runner for MCP App.
#
# Reproduces Transport CI locally (-Mode Full), fast targeted checks (-Mode Targeted),
# portable/installer verification (-Mode Packaging), and updater verification (-Mode Updater).
# Messages are in ASCII English so Windows PowerShell 5.1 reads the script safely without BOM.

[CmdletBinding()]
param(
    [ValidateSet("Full", "Targeted", "Packaging", "Updater")]
    [string]$Mode = "Full",
    [string]$Python = "",
    [string[]]$Targets = @(),
    [string]$BaseRef = "HEAD",
    [string]$ReportPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

if (-not $Python) {
    $Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
}
if (-not (Test-Path -LiteralPath $Python)) {
    Write-Error "Python executable not found: $Python. Provide -Python or create .venv first."
    exit 2
}

$env:QT_QPA_PLATFORM = "offscreen"
$env:PYTHONUTF8 = "1"

$GitSha = (& git rev-parse HEAD 2>$null | Select-Object -First 1)
if (-not $GitSha) { $GitSha = "unknown" }
$GitBranch = (& git rev-parse --abbrev-ref HEAD 2>$null | Select-Object -First 1)
if (-not $GitBranch) { $GitBranch = "unknown" }
$DirtyLines = @(& git status --porcelain 2>$null)
$GitDirtyCount = $DirtyLines.Count

$Script:Steps = New-Object System.Collections.ArrayList
$Script:StartedAt = [DateTime]::UtcNow
$TotalWatch = [System.Diagnostics.Stopwatch]::StartNew()

function Write-QaReport {
    param([string]$OverallStatus)
    if (-not $ReportPath) { return }
    $parent = Split-Path -Parent $ReportPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $TotalWatch.Stop()
    $payload = [ordered]@{
        mode                   = $Mode
        overall_status         = $OverallStatus
        git_sha                = $GitSha.Trim()
        git_branch             = $GitBranch.Trim()
        git_dirty_count        = $GitDirtyCount
        started_at_utc         = $Script:StartedAt.ToString("o")
        total_duration_seconds = [Math]::Round($TotalWatch.Elapsed.TotalSeconds, 2)
        steps                  = @($Script:Steps.ToArray())
    }
    $json = $payload | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($ReportPath, $json, [System.Text.UTF8Encoding]::new($false))
}

function Add-SkippedStep {
    param(
        [string]$Name,
        [string]$Reason
    )
    Write-Host "[SKIP] $Name - $Reason" -ForegroundColor Yellow
    [void]$Script:Steps.Add([ordered]@{
        name             = $Name
        status           = "SKIP"
        duration_seconds = 0.0
        exit_code        = 0
        detail           = $Reason
    })
}

function Invoke-QaStep {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    Write-Host "`n==> $Name" -ForegroundColor Cyan
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $code = 0
    $detail = ""
    try {
        $global:LASTEXITCODE = 0
        & $Action
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
            $code = [int]$LASTEXITCODE
            $detail = "Exited with code $code"
        }
    } catch {
        $code = if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
        $detail = $_.Exception.Message
    } finally {
        $sw.Stop()
    }
    $secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    if ($code -eq 0) {
        Write-Host ("[PASS] {0} ({1:N2}s)" -f $Name, $secs) -ForegroundColor Green
        [void]$Script:Steps.Add([ordered]@{
            name             = $Name
            status           = "PASS"
            duration_seconds = $secs
            exit_code        = 0
            detail           = ""
        })
        return
    }
    Write-Host ("[FAIL] {0} ({1:N2}s): {2}" -f $Name, $secs, $detail) -ForegroundColor Red
    [void]$Script:Steps.Add([ordered]@{
        name             = $Name
        status           = "FAIL"
        duration_seconds = $secs
        exit_code        = $code
        detail           = $detail
    })
    Print-QaSummary -OverallStatus "FAIL"
    Write-QaReport -OverallStatus "FAIL"
    exit $code
}

function Print-QaSummary {
    param([string]$OverallStatus)
    $TotalWatch.Stop()
    Write-Host "`n=== MCP App Local QA Summary ($Mode) ===" -ForegroundColor White
    Write-Host ("Git: {0} @ {1} (dirty files: {2})" -f $GitBranch.Trim(), $GitSha.Trim(), $GitDirtyCount)
    foreach ($s in $Script:Steps) {
        $tag = $s.status
        $line = ("  [{0,-4}] {1,-45} {2,6:N2}s" -f $tag, $s.name, $s.duration_seconds)
        if ($s.detail) { $line = "$line  ($($s.detail))" }
        Write-Host $line
    }
    Write-Host ("Overall: {0} in {1:N2}s" -f $OverallStatus, $TotalWatch.Elapsed.TotalSeconds)
}

function Get-AppVersion {
    $m = Select-String -Path (Join-Path $RepoRoot "app\__init__.py") -Pattern '__version__\s*=\s*"([^"]+)"' | Select-Object -First 1
    if (-not $m) { throw "Could not detect app.__version__ from app\__init__.py" }
    return $m.Matches[0].Groups[1].Value
}

function Find-IsccPath {
    $cmd = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    $candidates = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )
    return ($candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1)
}

function Invoke-FullSbomStep {
    Invoke-QaStep -Name "SBOM generation smoke check" -Action {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("mcpapp-sbom-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $tmp | Out-Null
        try {
            $outFile = Join-Path $tmp "SBOM.cdx.json"
            & $Python tools\generate_sbom.py --output $outFile
            if ($LASTEXITCODE -ne 0) { throw "generate_sbom.py failed" }
            if (-not (Test-Path -LiteralPath $outFile)) { throw "SBOM file was not created" }
        } finally {
            Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-AsgiSmokeStep {
    Invoke-QaStep -Name "Verify ASGI app initialization" -Action {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("mcpapp-asgi-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $tmp | Out-Null
        $oldEnv = @{}
        $smokeEnv = @{
            "MCP_DATA_DIR"        = $tmp
            "MCP_CONFIG_DIR"      = $tmp
            "MCP_LOG_DIR"         = (Join-Path $tmp "logs")
            "MCP_AUTOMATION_DIR"  = (Join-Path $tmp "automation")
            "MCP_SECRET_TOKEN"    = "local-qa-smoke-not-a-real-secret"
            "MCP_PUBLIC_URL"      = "https://qa.example.invalid/mcp"
            "MCP_ALLOW_QUERY_TOKEN" = "0"
            "MCP_JSON_RESPONSE"   = "1"
        }
        try {
            foreach ($k in $smokeEnv.Keys) {
                $oldEnv[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
                [Environment]::SetEnvironmentVariable($k, $smokeEnv[$k], "Process")
            }
            & $Python -c "from backend.server import build_app; app = build_app(); assert app is not None; print('MCP ASGI app created')"
            if ($LASTEXITCODE -ne 0) { throw "ASGI build_app() smoke check failed" }
        } finally {
            foreach ($k in $smokeEnv.Keys) {
                [Environment]::SetEnvironmentVariable($k, $oldEnv[$k], "Process")
            }
            Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
        }
    }
}

function Resolve-TargetedModules {
    if ($Targets -and $Targets.Count -gt 0) {
        return @($Targets)
    }
    $changed = New-Object System.Collections.Generic.HashSet[string]
    foreach ($line in @(& git diff --name-only $BaseRef 2>$null)) {
        if ($line -and $line.Trim()) { [void]$changed.Add(($line.Trim() -replace "\\", "/")) }
    }
    foreach ($line in $DirtyLines) {
        if ($line -and $line.Length -gt 3) {
            $rawPath = $line.Substring(3).Trim()
            if ($rawPath -match " -> (.+)$") { $rawPath = $Matches[1].Trim() }
            if ($rawPath) { [void]$changed.Add(($rawPath -replace "\\", "/")) }
        }
    }
    $mods = New-Object System.Collections.Generic.HashSet[string]
    $unitFiles = Get-ChildItem (Join-Path $RepoRoot "tests\unit") -Filter "test_*.py" -File -ErrorAction SilentlyContinue
    $intFiles = Get-ChildItem (Join-Path $RepoRoot "tests\integration") -Filter "test_*.py" -File -ErrorAction SilentlyContinue
    $allTests = @($unitFiles) + @($intFiles)

    foreach ($rel in $changed) {
        if ($rel -match '^tests/(unit|integration)/(test_[^/]+)\.py$') {
            [void]$mods.Add("tests.$($Matches[1]).$($Matches[2])")
            continue
        }
        if ($rel -match '\.py$' -or $rel -match '^packaging/' -or $rel -match '^\.github/' -or $rel -eq "pyproject.toml") {
            $stem = [System.IO.Path]::GetFileNameWithoutExtension($rel).ToLowerInvariant()
            $parts = @($rel.ToLowerInvariant() -split '/')
            foreach ($tf in $allTests) {
                $tName = $tf.BaseName.ToLowerInvariant()
                $folder = if ($tf.Directory.Name -eq "unit") { "unit" } else { "integration" }
                if ($stem -and $tName -match [regex]::Escape($stem)) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                } elseif (($parts -contains "gateway") -and ($tName -match "gateway|n09")) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                } elseif (($parts -contains "updater") -and ($tName -match "updater|n02")) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                } elseif (($stem -match "monitoring|admin_api|backup") -and ($tName -match "monitoring|automation|n08|n07a|n06")) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                } elseif (($parts -contains "workspaces") -and ($tName -match "workspace|n03|n04")) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                } elseif (($parts -contains "remote") -and ($tName -match "remote|ssh|n05")) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                } elseif (($parts -contains "extensions") -and ($tName -match "extension")) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                } elseif (($parts -contains "tools") -and ($tName -match "a33|a34|local_qa|release_signing")) {
                    [void]$mods.Add("tests.$folder.$($tf.BaseName)")
                }
            }
        }
    }
    return @($mods | Sort-Object)
}

$IsHostedCi = (([Environment]::GetEnvironmentVariable("GITHUB_ACTIONS", "Process") -eq "true") -and
               ([Environment]::GetEnvironmentVariable("RUNNER_ENVIRONMENT", "Process") -eq "github-hosted"))

switch ($Mode) {
    "Full" {
        Invoke-QaStep -Name "Compile modules" -Action {
            & $Python -m compileall -q backend app tests tools main.py
        }
        Invoke-QaStep -Name "Ruff lint check" -Action {
            & $Python -m ruff check app backend tests tools main.py
        }
        Invoke-QaStep -Name "Mypy static type check" -Action {
            & $Python -m mypy
        }
        Invoke-QaStep -Name "License policy check" -Action {
            & $Python tools\check_licenses.py
        }
        Invoke-FullSbomStep
        Invoke-QaStep -Name "Dependency vulnerability audit" -Action {
            & $Python -m pip_audit -r requirements\runtime.lock --no-deps --disable-pip
        }
        Invoke-QaStep -Name "Unit tests" -Action {
            & $Python -m unittest discover -s tests\unit -p "test_*.py" -v
        }
        Invoke-QaStep -Name "Integration tests" -Action {
            & $Python -m unittest discover -s tests\integration -p "test_*.py" -v
        }
        Invoke-AsgiSmokeStep
    }

    "Targeted" {
        Invoke-QaStep -Name "Compile modules" -Action {
            & $Python -m compileall -q backend app tests tools main.py
        }
        Invoke-QaStep -Name "Ruff lint check" -Action {
            & $Python -m ruff check app backend tests tools main.py
        }
        Invoke-QaStep -Name "Mypy static type check" -Action {
            & $Python -m mypy
        }
        $selectedTargets = @(Resolve-TargetedModules)
        if ($selectedTargets.Count -gt 0) {
            Invoke-QaStep -Name "Targeted unit/integration tests" -Action {
                & $Python -m unittest @selectedTargets -v
            }
        } else {
            Add-SkippedStep -Name "Targeted unit/integration tests" -Reason "No changed code/test targets matched (use -Targets or -Mode Full)"
        }
    }

    "Packaging" {
        $version = Get-AppVersion
        $iscc = Find-IsccPath
        if (-not $iscc -and $IsHostedCi) {
            Invoke-QaStep -Name "Locate Inno Setup (ISCC.exe)" -Action {
                throw "ISCC.exe is required on hosted CI runners"
            }
        }
        $buildArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $RepoRoot "packaging\build.ps1"), "-Python", $Python)
        if (-not $iscc) {
            $buildArgs += "-SkipInstaller"
            Add-SkippedStep -Name "Build Windows Setup.exe (ISCC.exe)" -Reason "Inno Setup 6 (ISCC.exe) is not installed on local host; running portable + selftest build"
        }
        Invoke-QaStep -Name "Build packaging artifacts (packaging/build.ps1)" -Action {
            & powershell @buildArgs
        }
        Invoke-QaStep -Name "Verify selftest, portable ZIP, notices, SBOM, and SHA256SUMS" -Action {
            $selftest = Join-Path $RepoRoot "build\selftest.txt"
            if (-not (Test-Path -LiteralPath $selftest)) { throw "Missing build\selftest.txt" }
            $selftestText = Get-Content -LiteralPath $selftest -Raw -Encoding UTF8
            if ($selftestText -notmatch "RESULT OK") { throw "Selftest report missing RESULT OK" }

            $distDir = Join-Path $RepoRoot "dist"
            $exeDir = Join-Path $distDir "MCPApp"
            $zipPath = Join-Path $distDir "MCPApp-$version-portable.zip"
            $sbomPath = Join-Path $distDir "SBOM.cdx.json"
            $sumsPath = Join-Path $distDir "SHA256SUMS.txt"
            foreach ($req in @($exeDir, $zipPath, $sbomPath, $sumsPath)) {
                if (-not (Test-Path -LiteralPath $req)) { throw "Missing build artifact: $req" }
            }
            & $Python tools\verify_distribution_notices.py $exeDir
            if ($LASTEXITCODE -ne 0) { throw "verify_distribution_notices.py failed on dist\MCPApp" }
            & $Python tools\verify_distribution_notices.py $zipPath
            if ($LASTEXITCODE -ne 0) { throw "verify_distribution_notices.py failed on portable zip" }

            foreach ($sumLine in (Get-Content -LiteralPath $sumsPath -Encoding ASCII)) {
                if ($sumLine -match '^([0-9a-fA-F]{64})\s+(.+)$') {
                    $expectedHash = $Matches[1].ToLowerInvariant()
                    $leaf = $Matches[2].Trim()
                    $targetFile = Join-Path $distDir $leaf
                    if (-not (Test-Path -LiteralPath $targetFile)) { throw "Missing file listed in SHA256SUMS.txt: $leaf" }
                    $actualHash = (Get-FileHash -LiteralPath $targetFile -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($actualHash -ne $expectedHash) { throw "SHA-256 mismatch for $leaf" }
                }
            }

            $setupPath = Join-Path $distDir "MCPApp-Setup-$version.exe"
            $manifestPath = Join-Path $distDir "update-manifest.json"
            if ((Test-Path -LiteralPath $setupPath) -and (Test-Path -LiteralPath $manifestPath)) {
                & $Python -c "import json, pathlib; from app.updater.models import UpdateManifest; data = json.loads(pathlib.Path(r'$manifestPath').read_text(encoding='utf-8')); m = UpdateManifest.from_dict(data); print('Manifest schema verified for', m.version)"
                if ($LASTEXITCODE -ne 0) { throw "UpdateManifest validation failed" }
            }
        }
        Invoke-QaStep -Name "Isolated packaged CLI smoke (--repair-acl)" -Action {
            $exePath = Join-Path $RepoRoot "dist\MCPApp\MCPApp.exe"
            $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("mcpapp-pkg-" + [guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Force -Path $tmp | Out-Null
            $oldEnv = @{}
            $pkgEnv = @{
                "MCP_DATA_DIR"       = $tmp
                "MCP_CONFIG_DIR"     = $tmp
                "MCP_LOG_DIR"        = (Join-Path $tmp "logs")
                "MCP_AUTOMATION_DIR" = (Join-Path $tmp "automation")
            }
            try {
                foreach ($k in $pkgEnv.Keys) {
                    $oldEnv[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
                    [Environment]::SetEnvironmentVariable($k, $pkgEnv[$k], "Process")
                }
                & $exePath --repair-acl
                if ($LASTEXITCODE -ne 0) { throw "Packaged MCPApp.exe --repair-acl failed" }
            } finally {
                foreach ($k in $pkgEnv.Keys) {
                    [Environment]::SetEnvironmentVariable($k, $oldEnv[$k], "Process")
                }
                Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
            }
        }
        $setupExe = Join-Path $RepoRoot "dist\MCPApp-Setup-$version.exe"
        if ($IsHostedCi -and (Test-Path -LiteralPath $setupExe)) {
            Invoke-QaStep -Name "Disposable Windows installer lifecycle verification" -Action {
                & powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify_windows_installer.ps1 -InstallerPath $setupExe -ExpectedVersion $version
            }
        } else {
            Add-SkippedStep -Name "Disposable Windows installer lifecycle verification" -Reason "CI_ONLY: requires isolated GitHub-hosted runner and Setup.exe"
        }
    }

    "Updater" {
        Invoke-QaStep -Name "Ruff lint (updater)" -Action {
            & $Python -m ruff check app\updater tools\release_manifest.py tools\accept_signed_update.py tools\release_upgrade_fixture.py tools\offline_release.py tools\updater_keygen.py
        }
        Invoke-QaStep -Name "Mypy static type check" -Action {
            & $Python -m mypy
        }
        Invoke-QaStep -Name "Updater unit and integration suites" -Action {
            & $Python -m unittest `
                tests.unit.test_n02_updater_security `
                tests.unit.test_n02_review_regressions `
                tests.unit.test_n02_final_regressions `
                tests.unit.test_updater_recovery_startup `
                tests.unit.test_offline_release `
                tests.unit.test_refresh_release_assets `
                tests.unit.test_release_dependency_lock `
                tests.unit.test_release_preflight `
                tests.unit.test_signed_acceptance_fixture_sources `
                tests.integration.test_n02_updater_lifecycle `
                tests.integration.test_release_1_0_0 -v
        }
        $version = Get-AppVersion
        $setupExe = Join-Path $RepoRoot "dist\MCPApp-Setup-$version.exe"
        if ($IsHostedCi -and (Test-Path -LiteralPath $setupExe)) {
            Invoke-QaStep -Name "Disposable signed-update acceptance (CI_ONLY)" -Action {
                & $Python tools\accept_signed_update.py
            }
        } else {
            Add-SkippedStep -Name "Disposable signed-update acceptance" -Reason "CI_ONLY: requires isolated GitHub-hosted runner"
        }
    }
}

Print-QaSummary -OverallStatus "PASS"
Write-QaReport -OverallStatus "PASS"
exit 0
