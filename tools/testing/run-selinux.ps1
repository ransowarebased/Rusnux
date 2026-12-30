<#
.SYNOPSIS
    Prove, from EL0 in QEMU, that the loaded SELinux policy is enforced.
.DESCRIPTION
    Builds the kernel and the test /init, boots them and checks every result and
    avc record, then requires the run to fail when one rule is weakened.
    See tools/testing/selftests/selinux/README.md.
#>
param(
    [switch]$NoBuild,
    [switch]$NoControls,
    [ValidateSet("2", "3", "both")]
    [string]$GicVersion = "both"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $NoBuild) {
    & (Join-Path $Root 'scripts/build.ps1')
}
$Options = @()
if ($NoControls) { $Options += "--no-controls" }
$Versions = if ($GicVersion -eq "both") { @("2", "3") } else { @($GicVersion) }
foreach ($Version in $Versions) {
    & python (Join-Path $PSScriptRoot 'selftests/selinux/run.py') --gic $Version @Options
    if ($LASTEXITCODE -ne 0) { throw "SELinux enforcement test failed (GICv$Version)." }
}
