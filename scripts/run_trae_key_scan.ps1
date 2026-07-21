# One-shot Windows SQLCipher key scanner for a running Trae process.
# Run from an elevated PowerShell after Trae CN has started.
#
# Usage:
#   .\scripts\run_trae_key_scan.ps1 -Database "C:\path\to\database.db" [-Output .\work\trae-sqlcipher-key.json] [-ProcessId 0]

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Database,

    [string]$Output = ".\work\trae-sqlcipher-key.json",

    [int]$ProcessId = 0
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Script = Join-Path $Root "src\scan_windows_trae_key.py"

if (-not (Test-Path $Script)) {
    throw "scanner not found: $Script"
}
if (-not (Test-Path $Database)) {
    throw "database not found: $Database"
}

Write-Host "database=$Database"
Write-Host "output=$Output"
if ($ProcessId -gt 0) {
    python $Script $Database -o $Output --pid $ProcessId
} else {
    python $Script $Database -o $Output
}
