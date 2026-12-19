<#
.SYNOPSIS
  Installs and starts WinSecurePCService as a permanent Automatic Windows Service (survives reboots),
  registers WinSecurePC.exe (--startup) to auto-start in the Windows System Tray (^ running icons popup) at every login,
  and immediately starts the System Tray shield icon in your current desktop session.
#>
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  throw "Please run install-service.ps1 from an Administrator PowerShell prompt."
}

$rootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$svcName = "WinSecurePCService"
$svcExe = Join-Path $rootDir "bin\WinSecurePC.Service.exe"
$widgetExe = Join-Path $rootDir "bin\WinSecurePC.exe"

if (-not (Test-Path $svcExe) -or -not (Test-Path $widgetExe)) {
  throw "Binaries not found in $rootDir\bin. Run .\build.ps1 first."
}

# 1. Stop any existing tray/widget & service instances cleanly
Get-Process -Name "WinSecurePC" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($existing) {
  if ($existing.Status -ne 'Stopped') { Stop-Service -Name $svcName -Force }
  & sc.exe delete $svcName | Out-Null
  Start-Sleep -Seconds 1
}

# 2. Install permanent Automatic Windows Service + auto-restart recovery policy
New-Service -Name $svcName `
  -BinaryPathName "`"$svcExe`"" `
  -DisplayName "WinSecurePC Firewall & GeoIP Guard" `
  -Description "Enforces offline GeoIP & TLD WFP blocks (CN/RU/IR/ME/APAC with FVEY exemptions) and tracks connections for the WinSecurePC System Tray Widget." `
  -StartupType Automatic | Out-Null

& sc.exe failure $svcName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

Start-Service -Name $svcName
$svcCheck = Get-Service -Name $svcName
$waitCount = 0
while ($svcCheck.Status -ne 'Running' -and $waitCount -lt 20) {
  Start-Sleep -Milliseconds 250
  $svcCheck.Refresh()
  $waitCount++
}

# 3. Register silent System Tray auto-start on Windows boot/login (HKLM + HKCU Run)
$startupCmd = "`"$widgetExe`" --startup"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "WinSecurePC" -Value $startupCmd -Type String -Force
Set-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "WinSecurePC" -Value $startupCmd -Type String -Force

# 4. Immediately launch the System Tray Shield Icon (--tray) detached (and backed continuously by WinSecurePCService's UserSessionTrayWatchdog)
$binDir = Split-Path -Parent $widgetExe
Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
  CommandLine = "`"$widgetExe`" --tray"
  CurrentDirectory = $binDir
} | Out-Null

Write-Host "[+] WinSecurePCService installed (StartupType: Automatic) and RUNNING." -ForegroundColor Green
Write-Host "[+] Registered System Tray auto-start on reboot (HKLM & HKCU Run -> WinSecurePC --startup)." -ForegroundColor Green
Write-Host "[+] Started WinSecurePC Shield Icon in the System Tray (^ notification area)." -ForegroundColor Cyan
