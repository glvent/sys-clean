#Requires -Version 5.1
<#
.SYNOPSIS
    Builds and installs sysclean via cargo (same as README manual steps).

.DESCRIPTION
    Preflights Rust toolchain, runs `cargo install --path . --bin sysclean --force`,
    then optionally verifies `sysclean` is on PATH.

.PARAMETER SkipVerify
    Skip post-install PATH / version checks (useful for CI).
#>
[CmdletBinding()]
param(
    [switch]$SkipVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Set-Location -LiteralPath $PSScriptRoot

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Error @"
cargo not found on PATH. Install Rust from https://rustup.rs then reopen PowerShell.
"@
}

Write-Host "Toolchain:" -ForegroundColor Cyan
& cargo --version
if ($LASTEXITCODE -ne 0) { throw "cargo --version failed with exit code $LASTEXITCODE" }
& rustc --version
if ($LASTEXITCODE -ne 0) { throw "rustc --version failed with exit code $LASTEXITCODE" }

$cargoToml = Join-Path $PSScriptRoot 'Cargo.toml'
if (-not (Test-Path -LiteralPath $cargoToml -PathType Leaf)) {
    throw "Cargo.toml not found at '$cargoToml'. Run this script from the SysClean repo root."
}

Write-Host "`nInstalling sysclean..." -ForegroundColor Cyan
& cargo install --path . --bin sysclean --force
if ($LASTEXITCODE -ne 0) {
    throw "cargo install failed with exit code $LASTEXITCODE"
}

if ($SkipVerify) {
    Write-Host "`nSkipVerify: skipping PATH check." -ForegroundColor Yellow
    return
}

$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$syscleanCmd = Get-Command sysclean -ErrorAction SilentlyContinue

if (-not $syscleanCmd) {
    Write-Warning @"
'sysclean' was not found on PATH. cargo usually installs binaries to:
  $cargoBin

Add that folder to your user PATH (or reopen PowerShell if you just installed Rust), then run:
  sysclean --version
"@
    return
}

Write-Host "`nVerification:" -ForegroundColor Cyan
Write-Host "  $($syscleanCmd.Source)"
Write-Host "  (Re-run this script after git pull so PATH uses the rebuilt binary.)" -ForegroundColor DarkGray
& sysclean --version
if ($LASTEXITCODE -ne 0) {
    throw "sysclean --version failed with exit code $LASTEXITCODE"
}

Write-Host "`nDone." -ForegroundColor Green
