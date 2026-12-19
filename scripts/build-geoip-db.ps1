<#
.SYNOPSIS
  Rebuilds data\geoip.bin offline from local RIR files in data\raw\
  (or refreshes RIR files only if -FetchRir is explicitly passed).
#>
param(
  [switch]$FetchRir,
  [string]$RawDir = (Join-Path $PSScriptRoot "..\data\raw"),
  [string]$OutFile = (Join-Path $PSScriptRoot "..\data\geoip.bin")
)
$ErrorActionPreference = "Stop"
$py = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }
$script = Join-Path $PSScriptRoot "compile_geoip.py"
$argsList = @("-B", $script, "--raw-dir", $RawDir, "--out", $OutFile)
if ($FetchRir) { $argsList += "--fetch-rir" }
& $py @argsList
if ($LASTEXITCODE -ne 0) { throw "GeoIP database build failed with exit code $LASTEXITCODE" }
