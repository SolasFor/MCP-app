# Safe isolated interactive preview launcher for MCP App (never touches %APPDATA%\MCPApp or port 8000).
[CmdletBinding()]
param(
    [switch]$SelftestOnly,
    [switch]$ForceReseed
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PreviewAppData = Join-Path $RepoRoot "build\interactive_preview\appdata"
$PreviewDataDir = Join-Path $PreviewAppData "MCPApp"
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$PackagedExe = Join-Path $RepoRoot "dist\MCPApp\MCPApp.exe"

if (-not (Test-Path $PackagedExe)) {
    throw "Packaged EXE not found at '$PackagedExe'. Run tools/verify_local.ps1 -Mode Packaging first."
}

if ($ForceReseed -or -not (Test-Path (Join-Path $PreviewDataDir "settings.json"))) {
    & $VenvPython (Join-Path $PSScriptRoot "seed_interactive_preview.py")
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

$runningProd = Get-Process -Name "MCPApp" -ErrorAction SilentlyContinue
if (-not $SelftestOnly -and $runningProd) {
    Write-Error "An existing MCPApp.exe process is running. Close it before launching the interactive preview so single-instance focus handoff does not redirect to production."
    exit 1
}

$env:APPDATA = $PreviewAppData
$env:LOCALAPPDATA = Join-Path $RepoRoot "build\interactive_preview\localappdata"
New-Item -ItemType Directory -Force -Path $env:LOCALAPPDATA | Out-Null

if ($SelftestOnly) {
    & $PackagedExe --selftest
    exit $LASTEXITCODE
}

Write-Host "Launching isolated MCP App preview:"
Write-Host "  EXE:     $PackagedExe"
Write-Host "  APPDATA: $PreviewDataDir"
Write-Host "  Port:    18765 (production port 8000 and real %APPDATA%\MCPApp untouched)"
Start-Process -FilePath $PackagedExe -WorkingDirectory $RepoRoot
