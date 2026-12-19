<#
.SYNOPSIS
  Stops and removes WinSecurePCService, removes Windows Taskbar startup auto-launch entries,
  and closes the running desktop widget cleanly. Requires Windows Administrator credentials.
#>
param(
  [PSCredential]$Credential
)
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Host "[*] Elevating uninstall-service.ps1 via Windows Administrator UAC prompt..." -ForegroundColor Yellow
  Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
  exit $LASTEXITCODE
}

$rootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$coreDll = Join-Path $rootDir "bin\WinSecurePC.Core.dll"
if (Test-Path $coreDll) {
  Add-Type -Path $coreDll
  if (-not $Credential) {
    $Credential = Get-Credential -UserName $env:USERNAME -Message "Enter Windows Administrator password to uninstall WinSecurePC"
  }
  if (-not $Credential) {
    throw "Administrator password verification cancelled; WinSecurePC remains installed."
  }
  $netCred = $Credential.GetNetworkCredential()
  $normUser = ""
  $errMsg = ""
  if (-not [WinSecurePC.Core.AdminPrivilegeGuard]::ValidateWindowsAdminCredentials($netCred.UserName, $netCred.Domain, $netCred.Password, [ref]$normUser, [ref]$errMsg)) {
    throw ("Administrator authentication failed: " + $errMsg)
  }
}

# 1. Close running desktop widget
Get-Process -Name "WinSecurePC" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 2. Remove Windows Startup auto-launch entries
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "WinSecurePC" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "WinSecurePC" -ErrorAction SilentlyContinue
$startupLnk = Join-Path ([Environment]::GetFolderPath("Startup")) "WinSecurePC.lnk"
if (Test-Path $startupLnk) { Remove-Item $startupLnk -Force -ErrorAction SilentlyContinue }

# 3. Stop and delete WinSecurePCService
$svcName = "WinSecurePCService"
$existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($existing) {
  if ($existing.Status -ne 'Stopped') { Stop-Service -Name $svcName -Force }
  & sc.exe delete $svcName | Out-Null
  Write-Host "[+] WinSecurePCService stopped and removed; startup taskbar entries cleaned up." -ForegroundColor Green
} else {
  Write-Host "[*] WinSecurePCService was not installed (startup taskbar entries cleaned up)." -ForegroundColor Yellow
}
