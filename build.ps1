<#
.SYNOPSIS
  Offline native build script for WinSecurePC (compiles Core DLL, Windows Service, WPF Desktop Widget, and Self-Tests).
  Stages any running/locked binaries cleanly via .old rename so all updated v1.4.2 artifacts always build in place.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$binDir = Join-Path $root "bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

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

Stage-IfLocked "$binDir\WinSecurePC.Core.dll"
Stage-IfLocked "$binDir\WinSecurePC.Service.exe"
Stage-IfLocked "$binDir\WinSecurePC.exe"
Stage-IfLocked "$binDir\WinSecurePC.Tests.exe"

$coreFiles = Get-ChildItem (Join-Path $root "src\Core\*.cs") | ForEach-Object { $_.FullName }

Write-Host "[*] Compiling WinSecurePC.Core.dll..." -ForegroundColor Cyan
& $csc /nologo /target:library /platform:x64 /optimize+ `
  /out:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.Security.dll `
  /r:System.Management.dll `
  /r:System.Web.Extensions.dll `
  $coreFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.Core.dll compilation failed" }

Write-Host "[*] Compiling WinSecurePC.Service.exe..." -ForegroundColor Cyan
$svcFiles = Get-ChildItem (Join-Path $root "src\Service\*.cs") | ForEach-Object { $_.FullName }
& $csc /nologo /target:exe /platform:x64 /optimize+ `
  /out:"$binDir\WinSecurePC.Service.exe" `
  /r:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.ServiceProcess.dll `
  $svcFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.Service.exe compilation failed" }

Write-Host "[*] Compiling WinSecurePC.exe (Native WPF Taskbar Widget + Shield Icon)..." -ForegroundColor Cyan
$icoPath = Join-Path $root "assets\winsecurepc.ico"
$widgetFiles = Get-ChildItem (Join-Path $root "src\Widget\*.cs") | ForEach-Object { $_.FullName }
& $csc /nologo /target:winexe /platform:x64 /optimize+ `
  /win32icon:"$icoPath" `
  /out:"$binDir\WinSecurePC.exe" `
  /r:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  /r:System.ServiceProcess.dll `
  /r:System.Drawing.dll `
  /r:System.Windows.Forms.dll `
  /r:System.Xaml.dll `
  /r:"$wpfDir\WindowsBase.dll" `
  /r:"$wpfDir\PresentationCore.dll" `
  /r:"$wpfDir\PresentationFramework.dll" `
  $widgetFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.exe compilation failed" }

Write-Host "[*] Compiling WinSecurePC.Tests.exe..." -ForegroundColor Cyan
$testFiles = Get-ChildItem (Join-Path $root "src\Tests\*.cs") | ForEach-Object { $_.FullName }
& $csc /nologo /target:exe /platform:x64 /optimize+ `
  /out:"$binDir\WinSecurePC.Tests.exe" `
  /r:"$binDir\WinSecurePC.Core.dll" `
  /r:System.dll `
  /r:System.Core.dll `
  $testFiles
if ($LASTEXITCODE -ne 0) { throw "WinSecurePC.Tests.exe compilation failed" }

if ($svc -and $isAdmin) {
  $svcNow = Get-Service -Name "WinSecurePCService" -ErrorAction SilentlyContinue
  if ($svcNow -and $svcNow.Status -ne 'Running') {
    Write-Host "[*] Starting WinSecurePCService..." -ForegroundColor Cyan
    Start-Service -Name "WinSecurePCService"
  }
}

$widgetNow = @(Get-Process -Name "WinSecurePC" -ErrorAction SilentlyContinue)
if (($restartWidgetAfterBuild -or $svc) -and $widgetNow.Count -eq 0) {
  Write-Host "[*] Relaunching WinSecurePC System Tray Shield Icon..." -ForegroundColor Cyan
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = "`"$binDir\WinSecurePC.exe`" --tray"
    CurrentDirectory = $binDir
  } | Out-Null
}

Write-Host "[+] Build succeeded -> $binDir\WinSecurePC.exe" -ForegroundColor Green
