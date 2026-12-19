<#
.SYNOPSIS
  Offline native build script for WinSecurePC (compiles Core DLL, Windows Service, WPF Desktop Widget, and Self-Tests).
  Stages any running/locked binaries cleanly via .old rename so all updated v5.3.0 artifacts always build in place.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$binDir = Join-Path $root "bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$buildLockFile = Join-Path $binDir ".building.lock"
Set-Content -Path $buildLockFile -Value ([DateTime]::UtcNow.ToString("o")) -Encoding UTF8 -Force

# Clean up any leftover .old files that are no longer locked, and stage any currently running binaries out of the way
function Stage-IfLocked([string]$path) {
  if (-not (Test-Path $path)) { return }
  try {
    $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $fs.Close()
  } catch {
    $old = "$path.old"
    Remove-Item $old -Force -ErrorAction SilentlyContinue
    if (Test-Path $old) {
      $old = "$path." + [Guid]::NewGuid().ToString("N").Substring(0, 6) + ".old"
    }
    Write-Host "[*] Staging running binary $(Split-Path $path -Leaf) -> $(Split-Path $old -Leaf)..." -ForegroundColor Yellow
    Move-Item -Path $path -Destination $old -Force
  }
}

Get-ChildItem -Path $binDir -Filter "*.old" -ErrorAction SilentlyContinue | ForEach-Object {
  Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
}

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$wpfDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF"
if (-not (Test-Path $csc)) {
  throw "64-bit C# compiler not found at $csc"
}

try {
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$svc = Get-Service -Name "WinSecurePCService" -ErrorAction SilentlyContinue
$restartSvcAfterBuild = $false
$liveWidgetProcs = @(Get-Process -Name "WinSecurePC" -ErrorAction SilentlyContinue)
$restartWidgetAfterBuild = ($liveWidgetProcs.Count -gt 0)

if ($restartWidgetAfterBuild) {
  Write-Host "[*] Stopping live WinSecurePC tray/widget temporarily to update binaries..." -ForegroundColor Yellow
  $liveWidgetProcs | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 500
}

if ($svc -and $svc.Status -eq 'Running' -and $isAdmin) {
  Write-Host "[*] Stopping WinSecurePCService temporarily to update binaries..." -ForegroundColor Yellow
  Stop-Service -Name "WinSecurePCService" -Force
  Start-Sleep -Milliseconds 600
  $restartSvcAfterBuild = $true
}

Stage-IfLocked "$binDir\BouncyCastle.Cryptography.dll"
Stage-IfLocked "$binDir\WinSecurePC.Core.dll"
Stage-IfLocked "$binDir\WinSecurePC.Service.exe"
Stage-IfLocked "$binDir\WinSecurePC.exe"
Stage-IfLocked "$binDir\WinSecurePC.Tests.exe"
Stage-IfLocked "$binDir\Uninstall.exe"

$bcLibSrc = Join-Path $root "lib\BouncyCastle.Cryptography.dll"
if (-not (Test-Path $bcLibSrc)) { throw "Required PQC library missing at $bcLibSrc" }
Copy-Item -LiteralPath $bcLibSrc -Destination "$binDir\BouncyCastle.Cryptography.dll" -Force

$coreFiles = Get-ChildItem (Join-Path $root "src\Core\*.cs") | ForEach-Object { $_.FullName }

Write-Host "[*] Compiling WinSecurePC.Core.dll..." -ForegroundColor Cyan
& $csc /nologo /debug- /target:library /platform:x64 /optimize+ `
  /out:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.Drawing.dll `
  /r:System.IO.Compression.dll `
  /r:System.IO.Compression.FileSystem.dll `
  /r:System.Security.dll `
  /r:System.ServiceProcess.dll `
  /r:System.Management.dll `
  /r:System.Web.Extensions.dll `
  /r:"$binDir\BouncyCastle.Cryptography.dll" `
  /r:"$wpfDir\WindowsBase.dll" `
  $coreFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.Core.dll compilation failed" }

Write-Host "[*] Compiling WinSecurePC.Service.exe..." -ForegroundColor Cyan
$svcFiles = Get-ChildItem (Join-Path $root "src\Service\*.cs") | ForEach-Object { $_.FullName }
& $csc /nologo /debug- /target:exe /platform:x64 /optimize+ `
  /out:"$binDir\WinSecurePC.Service.exe" `
  /r:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.ServiceProcess.dll `
  $svcFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.Service.exe compilation failed" }

Write-Host "[*] Compiling WinSecurePC.exe (Native WPF Taskbar Widget + Shield Icon)..." -ForegroundColor Cyan
$icoPath = Join-Path $root "assets\winsecurepc.ico"
$avFacePath = Join-Path $root "assets\avatars\avatar-preset-matrix-face.jpg"
$avFemalePath = Join-Path $root "assets\avatars\avatar-preset-female.jpg"
$avMalePath = Join-Path $root "assets\avatars\avatar-preset-male.jpg"
$flagsZipPath = Join-Path $root "assets\country-flags-w160.zip"
foreach ($avReq in @($avFacePath, $avFemalePath, $avMalePath, $flagsZipPath)) {
  if (-not (Test-Path $avReq)) { throw "Required visual asset missing at $avReq" }
}
$widgetFiles = Get-ChildItem (Join-Path $root "src\Widget\*.cs") | ForEach-Object { $_.FullName }
& $csc /nologo /debug- /target:winexe /platform:x64 /optimize+ `
  /win32icon:"$icoPath" `
  /resource:"$avFacePath,WinSecurePC.Avatar.face.jpg" `
  /resource:"$avFemalePath,WinSecurePC.Avatar.female.jpg" `
  /resource:"$avMalePath,WinSecurePC.Avatar.male.jpg" `
  /resource:"$flagsZipPath,WinSecurePC.Flags.w160.zip" `
  /out:"$binDir\WinSecurePC.exe" `
  /r:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.IO.Compression.dll `
  /r:System.IO.Compression.FileSystem.dll `
  /r:System.ServiceProcess.dll `
  /r:System.Drawing.dll `
  /r:System.Windows.Forms.dll `
  /r:System.Web.Extensions.dll `
  /r:System.Xaml.dll `
  /r:"$wpfDir\WindowsBase.dll" `
  /r:"$wpfDir\PresentationCore.dll" `
  /r:"$wpfDir\PresentationFramework.dll" `
  $widgetFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.exe compilation failed" }

Write-Host "[*] Compiling WinSecurePC.Tests.exe..." -ForegroundColor Cyan
$testFiles = Get-ChildItem (Join-Path $root "src\Tests\*.cs") | ForEach-Object { $_.FullName }
& $csc /nologo /debug- /target:exe /platform:x64 /optimize+ `
  /out:"$binDir\WinSecurePC.Tests.exe" `
  /r:"$binDir\WinSecurePC.Core.dll" `
  /r:"$binDir\WinSecurePC.exe" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.IO.Compression.dll `
  /r:System.IO.Compression.FileSystem.dll `
  /r:System.Drawing.dll `
  /r:System.ServiceProcess.dll `
  /r:System.Web.Extensions.dll `
  /r:System.Xaml.dll `
  /r:"$binDir\BouncyCastle.Cryptography.dll" `
  /r:"$wpfDir\WindowsBase.dll" `
  /r:"$wpfDir\PresentationCore.dll" `
  /r:"$wpfDir\PresentationFramework.dll" `
  $testFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.Tests.exe compilation failed" }

$adminManifest = Join-Path $root "assets\require-admin.manifest"
Write-Host "[*] Compiling standalone single-file Uninstall.exe..." -ForegroundColor Cyan
$uninstFiles = Get-ChildItem (Join-Path $root "src\Uninstaller\*.cs") | ForEach-Object { $_.FullName }
& $csc /nologo /debug- /target:winexe /platform:x64 /optimize+ `
  /win32icon:"$icoPath" `
  /win32manifest:"$adminManifest" `
  /resource:"$binDir\WinSecurePC.Core.dll",WinSecurePC.Core.dll `
  /resource:"$binDir\BouncyCastle.Cryptography.dll",BouncyCastle.Cryptography.dll `
  /out:"$binDir\Uninstall.exe" `
  /r:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.ServiceProcess.dll `
  /r:System.Xaml.dll `
  /r:"$wpfDir\WindowsBase.dll" `
  /r:"$wpfDir\PresentationCore.dll" `
  /r:"$wpfDir\PresentationFramework.dll" `
  $uninstFiles
if ($LASTEXITCODE -ne 0) { throw "Uninstall.exe compilation failed" }

Write-Host "[*] Packaging sanitized commercial payload & compiling standalone WinSecurePC-Setup.exe..." -ForegroundColor Cyan
$distDir = Join-Path $root "dist"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$stageRoot = Join-Path ([IO.Path]::GetTempPath()) ("WinSecurePC_Pkg_" + [Guid]::NewGuid().ToString("N").Substring(0, 10))
$stagePayloadDir = Join-Path $stageRoot "payload"
New-Item -ItemType Directory -Force -Path $stagePayloadDir | Out-Null

try {
  # 1. Root uninstaller & product documentation
  Copy-Item -LiteralPath "$binDir\Uninstall.exe" -Destination (Join-Path $stagePayloadDir "Uninstall.exe") -Force
  foreach ($docFile in @("LICENSE", "README.md", "CHANGELOG.md")) {
    $docSrc = Join-Path $root $docFile
    if (Test-Path $docSrc) {
      Copy-Item -LiteralPath $docSrc -Destination (Join-Path $stagePayloadDir $docFile) -Force
    }
  }

  # 2. Compiled application binaries (strictly excluding test runner, .pdb, .old)
  $stageBin = Join-Path $stagePayloadDir "bin"
  New-Item -ItemType Directory -Force -Path $stageBin | Out-Null
  foreach ($binFile in @("BouncyCastle.Cryptography.dll", "WinSecurePC.Core.dll", "WinSecurePC.Service.exe", "WinSecurePC.exe")) {
    Copy-Item -LiteralPath (Join-Path $binDir $binFile) -Destination (Join-Path $stageBin $binFile) -Force
  }

  # 3. Static visual assets & report templates
  $stageAssets = Join-Path $stagePayloadDir "assets"
  New-Item -ItemType Directory -Force -Path $stageAssets | Out-Null
  Get-ChildItem (Join-Path $root "assets") -File | Where-Object { $_.Extension -ne ".manifest" } | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageAssets $_.Name) -Force
  }

  $repTplDir = Join-Path $root "ReportTemplates"
  if (Test-Path $repTplDir) {
    $stageTpl = Join-Path $stagePayloadDir "ReportTemplates"
    New-Item -ItemType Directory -Force -Path $stageTpl | Out-Null
    Get-ChildItem $repTplDir -File | ForEach-Object {
      Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageTpl $_.Name) -Force
    }
  }

  # 4. Bundled sandboxed local LLM runtime engine (strictly excluding any .gguf model weights — GGUF stays on-demand!)
  $engineLlamaDir = Join-Path $root "engine\llama"
  if (Test-Path $engineLlamaDir) {
    $stageEngine = Join-Path $stagePayloadDir "engine\llama"
    New-Item -ItemType Directory -Force -Path $stageEngine | Out-Null
    Get-ChildItem $engineLlamaDir -File | Where-Object { $_.Extension -ne ".gguf" } | ForEach-Object {
      Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageEngine $_.Name) -Force
    }
  }

  # 5. Strictly whitelisted immutable offline GeoIP & World Map binary databases ONLY (zero keys, zero PQC state, zero logs!)
  $stageData = Join-Path $stagePayloadDir "data"
  New-Item -ItemType Directory -Force -Path $stageData | Out-Null
  $allowedStaticData = @(
    "geoip.bin",
    "geoip.manifest.json",
    "geoip-city.bin.gz",
    "world-admin1.bin.gz",
    "world-cities.bin",
    "world-countries.bin",
    "country-flags-w160.zip"
  )
  foreach ($mapFile in $allowedStaticData) {
    $mapSrc = Join-Path $root ("data\" + $mapFile)
    if (-not (Test-Path $mapSrc)) { throw "Required static offline map database missing: $mapSrc" }
    Copy-Item -LiteralPath $mapSrc -Destination (Join-Path $stageData $mapFile) -Force
  }

  $stagedFiles = Get-ChildItem $stagePayloadDir -Recurse -File
  $uncompressedBytes = ($stagedFiles | Measure-Object -Property Length -Sum).Sum

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $payloadZipPath = Join-Path $stageRoot "WinSecurePC.Payload.zip"
  [System.IO.Compression.ZipFile]::CreateFromDirectory(
    $stagePayloadDir,
    $payloadZipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false)

  $sha384 = [System.Security.Cryptography.SHA384]::Create()
  $zipBytes = [System.IO.File]::ReadAllBytes($payloadZipPath)
  $hashBytes = $sha384.ComputeHash($zipBytes)
  $sha384.Dispose()
  $sha384Hex = ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLowerInvariant()

  $manifestCsPath = Join-Path $stageRoot "PayloadManifest.g.cs"
  $manifestCode = @"
namespace WinSecurePC.Installer
{
    internal static class GeneratedPayloadManifest
    {
        public const string PayloadSha384Hex = "$sha384Hex";
        public const long UncompressedBytes = ${uncompressedBytes}L;
    }
}
"@
  [System.IO.File]::WriteAllText($manifestCsPath, $manifestCode, (New-Object System.Text.UTF8Encoding($false)))

  $setupOutExe = Join-Path $distDir "WinSecurePC-Setup.exe"
  Stage-IfLocked $setupOutExe
  $instFiles = @(Get-ChildItem (Join-Path $root "src\Installer\*.cs") | ForEach-Object { $_.FullName }) + @($manifestCsPath)

  & $csc /nologo /debug- /target:winexe /platform:x64 /optimize+ `
    /win32icon:"$icoPath" `
    /win32manifest:"$adminManifest" `
    /resource:"$binDir\WinSecurePC.Core.dll",WinSecurePC.Core.dll `
    /resource:"$binDir\BouncyCastle.Cryptography.dll",BouncyCastle.Cryptography.dll `
    /resource:"$payloadZipPath",WinSecurePC.Payload.zip `
    /out:"$setupOutExe" `
    /r:"$binDir\WinSecurePC.Core.dll" `
    /r:System.dll `
    /r:System.Core.dll `
    /r:System.Drawing.dll `
    /r:System.Windows.Forms.dll `
    /r:System.ServiceProcess.dll `
    /r:System.Xaml.dll `
    /r:"$wpfDir\WindowsBase.dll" `
    /r:"$wpfDir\PresentationCore.dll" `
    /r:"$wpfDir\PresentationFramework.dll" `
    $instFiles
  if ($LASTEXITCODE -ne 0) { throw "WinSecurePC-Setup.exe compilation failed" }

  $setupMb = [Math]::Round((Get-Item $setupOutExe).Length / 1MB, 2)
  Write-Host "[+] Built commercial single-file installer -> $setupOutExe ($setupMb MB, SHA-384: $($sha384Hex.Substring(0,24))...)" -ForegroundColor Green
} finally {
  Remove-Item $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
}
} finally {
  Remove-Item $buildLockFile -Force -ErrorAction SilentlyContinue
}

if ($svc -and $isAdmin) {
  $svcNow = Get-Service -Name "WinSecurePCService" -ErrorAction SilentlyContinue
  if ($svcNow -and $svcNow.Status -ne 'Running') {
    Write-Host "[*] Starting WinSecurePCService..." -ForegroundColor Cyan
    Start-Service -Name "WinSecurePCService"
  }
}

$widgetNow = @(Get-Process -Name "WinSecurePC" -ErrorAction SilentlyContinue)
if (($restartWidgetAfterBuild -or $svc) -and $widgetNow.Count -eq 0) {
  Write-Host "[*] Relaunching WinSecurePC System Tray Shield Icon (detached)..." -ForegroundColor Cyan
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = "`"$binDir\WinSecurePC.exe`" --tray"
    CurrentDirectory = $binDir
  } | Out-Null
}

Write-Host "[+] Build succeeded -> $binDir\WinSecurePC.exe" -ForegroundColor Green
