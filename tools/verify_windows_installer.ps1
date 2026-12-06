# Shared CI-only installer acceptance. Never execute against the owner's Windows profile.
param([ValidateSet("Clean", "Migration", "Both")][string]$Mode = "Clean")
$ErrorActionPreference = "Stop"
if ($env:GITHUB_ACTIONS -ne "true" -or $env:RUNNER_ENVIRONMENT -ne "github-hosted" -or $env:RUNNER_OS -ne "Windows") {
  throw "Installer acceptance requires an isolated GitHub-hosted Windows runner"
}
$ErrorActionPreference = "Stop"
$version = (Select-String -Path app/__init__.py -Pattern '__version__\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$SetupExe = (Resolve-Path "dist/MCPApp-Setup-$version.exe").Path
./.venv-build/Scripts/python.exe tools/verify_distribution_notices.py "dist/MCPApp-$version-portable.zip"
if ($LASTEXITCODE -ne 0) { throw "Portable license notice verification failed" }

# 1. Verify SHA256SUMS.txt covers Setup EXE, portable ZIP, and SBOM accurately
$sumLines = Get-Content "dist/SHA256SUMS.txt" -Encoding ASCII | Where-Object { $_.Trim() }
if (-not ($sumLines | Where-Object { $_ -match ([regex]::Escape("MCPApp-Setup-$version.exe")) })) {
  throw "MCPApp-Setup-$version.exe missing from dist/SHA256SUMS.txt"
}
foreach ($line in $sumLines) {
  if ($line -notmatch '^([0-9a-f]{64})\s+(.+)$') { throw "Malformed SHA256SUMS line: $line" }
  $expected = $matches[1].ToLowerInvariant()
  $target = Join-Path "dist" $matches[2].Trim()
  if (-not (Test-Path $target)) { throw "Missing checksum target: $target" }
  $actual = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $expected) { throw "SHA-256 mismatch for $($matches[2]): expected $expected, got $actual" }
}

function Invoke-InstallerScenario([bool]$PreviousReleaseMigration) {
  $OrigAppData = $env:APPDATA
  $OrigLocalAppData = $env:LOCALAPPDATA
  $WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("mcpapp_setup_test_" + [guid]::NewGuid().ToString("N"))
  $ProfileDir = Join-Path $WorkDir "profile"
  New-Item -ItemType Directory -Force -Path "$ProfileDir\Roaming", "$ProfileDir\Local" | Out-Null

  $InstallDir = Join-Path $OrigLocalAppData "Programs\MCP app"
  $InstalledExe = Join-Path $InstallDir "MCPApp.exe"
  $StartMenuLnk = Join-Path $OrigAppData "Microsoft\Windows\Start Menu\Programs\MCP app.lnk"
  $UninstKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{8F3C2A71-4D5E-4B9A-9C61-2E7A1D0B5F43}_is1"
  $DataDir = "$ProfileDir\Roaming\MCPApp"
  $VenvPy = (Resolve-Path ".venv-build\Scripts\python.exe").Path

  function Invoke-InstalledRuntimeCheck([string]$Tag, [int]$Port) {
    $env:APPDATA = "$ProfileDir\Roaming"
    $env:LOCALAPPDATA = "$ProfileDir\Local"
    try {
      $stReport = Join-Path $WorkDir "selftest-$Tag.txt"
      $stProc = Start-Process -FilePath $InstalledExe -ArgumentList @("--selftest", "`"$stReport`"") -Wait -PassThru -WindowStyle Hidden
      if ($stProc.ExitCode -ne 0) { throw "Installed selftest ($Tag) exited $($stProc.ExitCode)" }
      $stText = Get-Content $stReport -Raw -Encoding UTF8
      if ($stText -notmatch 'RESULT OK' -or $stText -notmatch 'WindowsPlatformAdapter') {
        throw "Installed selftest ($Tag) unexpected output:`n$stText"
      }

      $env:MCP_PORT = "$Port"
      $env:MCP_ADMIN_PORT = "$($Port + 1)"
      $hlProc = Start-Process -FilePath $InstalledExe -ArgumentList @("--headless") -PassThru -WindowStyle Hidden
      try {
        $healthy = $false
        for ($i = 0; $i -lt 30; $i++) {
          Start-Sleep -Milliseconds 400
          if ($hlProc.HasExited) { throw "Installed headless ($Tag) exited prematurely ($($hlProc.ExitCode))" }
          try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/health" -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) { $healthy = $true; break }
          } catch {}
        }
        if (-not $healthy) { throw "Installed headless ($Tag) /health did not return 200" }
        $unauthCode = 0
        try {
          Invoke-WebRequest -Uri "http://127.0.0.1:$Port/mcp" -Method Post -Body '{}' -ContentType "application/json" -UseBasicParsing -TimeoutSec 2 | Out-Null
        } catch {
          if ($_.Exception.Response) { $unauthCode = [int]$_.Exception.Response.StatusCode }
        }
        if ($unauthCode -ne 401) { throw "Expected HTTP 401 on unauthenticated /mcp ($Tag), got $unauthCode" }
      } finally {
        if (-not $hlProc.HasExited) {
          Stop-Process -Id $hlProc.Id -Force
          $hlProc.WaitForExit(5000) | Out-Null
        }
        Remove-Item Env:\MCP_PORT, Env:\MCP_ADMIN_PORT -ErrorAction SilentlyContinue
      }
    } finally {
      $env:APPDATA = $OrigAppData
      $env:LOCALAPPDATA = $OrigLocalAppData
    }
  }

  try {
    # 2. Clean per-user silent installation (no admin rights required)
    $InitialSetup = $SetupExe
    $InitialVersion = $version
    if ($PreviousReleaseMigration -and $version -eq "1.2.2") {
      $InitialSetup = Join-Path $WorkDir "MCPApp-Setup-1.2.1.exe"
      Invoke-WebRequest -Uri "https://github.com/SolasFor/MCP-app/releases/download/v1.2.1/MCPApp-Setup-1.2.1.exe" -OutFile $InitialSetup -UseBasicParsing
      if ((Get-FileHash $InitialSetup -Algorithm SHA256).Hash.ToLowerInvariant() -ne "21eb015c519d109e5c1a0b192ce751e248613196bbf13fb82af783d21661de8d") { throw "Previous installer SHA256 mismatch" }
      $InitialVersion = "1.2.1"
    } elseif ($PreviousReleaseMigration -and $version -eq "1.2.3") {
      $InitialSetup = Join-Path $WorkDir "MCPApp-Setup-1.2.2.exe"
      Invoke-WebRequest -Uri "https://github.com/SolasFor/MCP-app/releases/download/v1.2.2/MCPApp-Setup-1.2.2.exe" -OutFile $InitialSetup -UseBasicParsing
      if ((Get-FileHash $InitialSetup -Algorithm SHA256).Hash.ToLowerInvariant() -ne "137a4d57ea1b0eedf7a3a6ba82defac3bc4d09d61831b8deee32e6c1b1f54a58") { throw "Previous installer SHA256 mismatch" }
      $InitialVersion = "1.2.2"
    } elseif ($PreviousReleaseMigration -and $version -eq "1.2.4") {
      $InitialSetup = Join-Path $WorkDir "MCPApp-Setup-1.2.3.exe"
      Invoke-WebRequest -Uri "https://github.com/SolasFor/MCP-app/releases/download/v1.2.3/MCPApp-Setup-1.2.3.exe" -OutFile $InitialSetup -UseBasicParsing
      if ((Get-FileHash $InitialSetup -Algorithm SHA256).Hash.ToLowerInvariant() -ne "71f84bf5c7a8d225a559490d9a149db4a2f3033a517db224181bc0198c0f505c") { throw "Previous installer SHA256 mismatch" }
      $InitialVersion = "1.2.3"
    } elseif ($PreviousReleaseMigration -and $version -eq "1.2.5") {
      $InitialSetup = Join-Path $WorkDir "MCPApp-Setup-1.2.4.exe"
      Invoke-WebRequest -Uri "https://github.com/SolasFor/MCP-app/releases/download/v1.2.4/MCPApp-Setup-1.2.4.exe" -OutFile $InitialSetup -UseBasicParsing
      if ((Get-FileHash $InitialSetup -Algorithm SHA256).Hash.ToLowerInvariant() -ne "cb2211ae6951c2ab786c5823d6226cd91c9fd3f5be85e85335c2b7a2e8dd7299") { throw "Previous installer SHA256 mismatch" }
      $InitialVersion = "1.2.4"
    } elseif ($PreviousReleaseMigration) {
      throw "No pinned previous release for $version; update migration pins before acceptance"
    }
    $p1 = Start-Process -FilePath $InitialSetup -ArgumentList @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CURRENTUSER", "/LOG=`"$WorkDir\install1.log`"") -Wait -PassThru
    if ($p1.ExitCode -ne 0) { throw "Initial silent install failed with exit code $($p1.ExitCode)" }

    foreach ($req in @($InstalledExe, (Join-Path $InstallDir "_internal\bin\cloudflared.exe"), (Join-Path $InstallDir "unins000.exe"), $StartMenuLnk)) {
      if (-not (Test-Path $req)) { throw "Missing post-install item: $req" }
    }
    if (-not (Test-Path $UninstKey)) { throw "Missing Uninstall registry key: $UninstKey" }
    $regProps = Get-ItemProperty $UninstKey
    if ($regProps.DisplayVersion -ne $InitialVersion) { throw "Initial DisplayVersion mismatch" }
    if ($InitialVersion -eq $version) {
      & $VenvPy tools/verify_distribution_notices.py $InstallDir
      if ($LASTEXITCODE -ne 0) { throw "Installed license notice verification failed" }
    }

    # 3. Runtime checks, owner token creation, settings marker, and --repair-acl in isolated profile
    Invoke-InstalledRuntimeCheck -Tag "fresh" -Port 18971
    $TokenPath = Join-Path $DataDir "token.json"
    $KeyPath = Join-Path $DataDir "secrets\secrets.key"
    if (-not (Test-Path $TokenPath)) { throw "token.json not created after installed run" }
    if (-not (Test-Path $KeyPath)) { throw "secrets.key not created after installed run" }
    $TokenHash1 = (Get-FileHash -Path $TokenPath -Algorithm SHA256).Hash
    Set-Content -Path (Join-Path $DataDir "settings.json") -Value '{"port": 18971}' -Encoding UTF8
    if ($InitialVersion -ne $version) {
      $PreviousTag = "v$InitialVersion"
      $CommitMap = @{
        "1.2.1" = "088849450be88a5b3ab75ec6f54dacb637823b83"
        "1.2.2" = "ecb4840b2bfaf5be8e92b343510723a6b4f3d250"
        "1.2.3" = "99b30c98527b190491c5dd2a3769457bc7525fbf"
        "1.2.4" = "55c191c69bb0f49157bbd33e12bd9eeaa5a8aac7"
      }
      $PreviousCommit = $CommitMap[$InitialVersion]
      if (-not $PreviousCommit) { throw "No pinned release commit for $InitialVersion" }
      git fetch origin ("refs/tags/{0}:refs/tags/{0}" -f $PreviousTag)
      if ($LASTEXITCODE -ne 0 -or (git rev-parse ($PreviousTag + "^{commit}")).Trim() -ne $PreviousCommit) { throw "Previous release source pin mismatch" }
      $OldSourceZip = Join-Path $WorkDir "old-source.zip"
      $OldSource = Join-Path $WorkDir "old-source"
      git archive --format=zip --output=$OldSourceZip $PreviousTag app backend
      if ($LASTEXITCODE -ne 0) { throw "Previous source extraction failed" }
      Expand-Archive -LiteralPath $OldSourceZip -DestinationPath $OldSource
      & $VenvPy tools/release_upgrade_fixture.py seed $ProfileDir $OldSource --expected-version $InitialVersion
      if ($LASTEXITCODE -ne 0) { throw "Old-version OAuth fixture failed" }
    }

    $StaleMarker = Join-Path $InstallDir "_internal\stale_old_version.marker"
    Set-Content -Path $StaleMarker -Value "old-version-leftover" -Encoding ASCII

    $DmgDir = Join-Path $DataDir "extensions\installed"
    New-Item -ItemType Directory -Force -Path $DmgDir | Out-Null
    & $VenvPy -c "import win32security; sd=win32security.SECURITY_DESCRIPTOR(); dacl=win32security.ACL(); sd.SetSecurityDescriptorDacl(1, dacl, 0); win32security.SetNamedSecurityInfo(r'$DmgDir', win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION, None, None, dacl, None)"
    if ($LASTEXITCODE -ne 0) { throw "Failed to simulate damaged DACL on $DmgDir" }

    $env:APPDATA = "$ProfileDir\Roaming"
    $env:LOCALAPPDATA = "$ProfileDir\Local"
    try {
      $RepJsonPath = Join-Path $WorkDir "acl-repair.json"
      $repProc = Start-Process -FilePath $InstalledExe -ArgumentList @("--repair-acl", "`"$RepJsonPath`"") -Wait -PassThru -WindowStyle Hidden
      if (Test-Path $RepJsonPath) { Write-Host (Get-Content $RepJsonPath -Raw -Encoding UTF8) }
      if ($repProc.ExitCode -ne 0) { throw "Installed --repair-acl exited $($repProc.ExitCode)" }
      $repObj = Get-Content $RepJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
      if (-not $repObj.ok) { throw "Installed --repair-acl failed: unrecoverable=$($repObj.unrecoverable_paths | ConvertTo-Json -Compress)" }
      if ((Get-FileHash -Path $TokenPath -Algorithm SHA256).Hash -ne $TokenHash1) {
        throw "token.json modified during --repair-acl"
      }
    } finally {
      $env:APPDATA = $OrigAppData
      $env:LOCALAPPDATA = $OrigLocalAppData
    }

    # 4. In-place upgrade install over existing installation
    $p2 = Start-Process -FilePath $SetupExe -ArgumentList @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CURRENTUSER", "/LOG=`"$WorkDir\install2.log`"") -Wait -PassThru
    if ($p2.ExitCode -ne 0) { throw "Upgrade silent install failed with exit code $($p2.ExitCode)" }
    if ((Get-ItemProperty $UninstKey).DisplayVersion -ne $version) { throw "Post-upgrade DisplayVersion mismatch" }
    & $VenvPy tools/verify_distribution_notices.py $InstallDir
    if ($LASTEXITCODE -ne 0) { throw "Upgraded license notice verification failed" }
    Write-Host "Installer upgrade $InitialVersion -> $version verified"
    if (Test-Path $StaleMarker) { throw "[InstallDelete] failed to remove stale _internal marker during upgrade" }
    if ((Get-FileHash -Path $TokenPath -Algorithm SHA256).Hash -ne $TokenHash1) {
      throw "token.json changed during in-place upgrade"
    }
    if (-not (Test-Path (Join-Path $DataDir "settings.json")) -or -not (Test-Path $KeyPath)) {
      throw "User profile data lost during upgrade"
    }

    Invoke-InstalledRuntimeCheck -Tag "upgrade" -Port 18973
    if ($InitialVersion -ne $version) {
      & $VenvPy tools/release_upgrade_fixture.py verify $ProfileDir (Get-Location).Path --expected-version $version
      if ($LASTEXITCODE -ne 0) { throw "OAuth migration fixture failed" }
    }
    if ((Get-FileHash -Path $TokenPath -Algorithm SHA256).Hash -ne $TokenHash1) {
      throw "token.json changed after post-upgrade headless run"
    }

    # 5. Clean uninstall preserves user profile data while removing binaries, shortcut & registry entry
    $UninsExe = Join-Path $InstallDir "unins000.exe"
    $uProc = Start-Process -FilePath $UninsExe -ArgumentList @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/LOG=`"$WorkDir\uninstall.log`"") -Wait -PassThru
    if ($uProc.ExitCode -ne 0) { throw "Uninstall exited with code $($uProc.ExitCode)" }
    $uninstalled = $false
    for ($i = 0; $i -lt 50; $i++) {
      if ((-not (Test-Path $InstalledExe)) -and (-not (Test-Path $UninstKey)) -and (-not (Test-Path $StartMenuLnk))) {
        $uninstalled = $true
        break
      }
      Start-Sleep -Milliseconds 500
    }
    if (-not $uninstalled) {
      throw "Uninstall did not clean binary/shortcut/registry within timeout"
    }
    if ((Get-FileHash -Path $TokenPath -Algorithm SHA256).Hash -ne $TokenHash1 -or -not (Test-Path $KeyPath)) {
      throw "Uninstall unexpectedly deleted or altered user data under APPDATA\MCPApp"
    }
    Write-Host "Clean-VM Setup install, --selftest, --headless, --repair-acl, upgrade, and uninstall: ALL PASSED"
  } catch {
    foreach ($logName in @("install1.log", "install2.log", "uninstall.log")) {
      $lp = Join-Path $WorkDir $logName
      if (Test-Path $lp) {
        Write-Host "=== $logName ==="
        Get-Content $lp -Tail 60
      }
    }
    throw
  } finally {
    $env:APPDATA = $OrigAppData
    $env:LOCALAPPDATA = $OrigLocalAppData
    Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
  }
}

if ($Mode -in @("Clean", "Both")) { Invoke-InstallerScenario $false }
if ($Mode -in @("Migration", "Both")) { Invoke-InstallerScenario $true }
