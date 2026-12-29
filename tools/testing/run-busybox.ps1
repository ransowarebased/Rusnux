param(
    [switch]$Test,
    [switch]$Trace,
    [switch]$NoBuild,
    [switch]$Release,
    [ValidateSet(2,3)][int]$GicVersion = 2
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $NoBuild) {
    & (Join-Path $Root 'scripts/build.ps1') -Release:$Release
}
& python (Join-Path $Root 'scripts/initramfs.py')
if ($LASTEXITCODE -ne 0) { throw "Failed to build initramfs" }
$Options = @("--gic", "$GicVersion")
if ($Test) { $Options += "--test" }
if ($Trace) { $Options += "--trace" }
& python (Join-Path $PSScriptRoot 'busybox.py') @Options
if ($LASTEXITCODE -ne 0) { throw "BusyBox QEMU session failed" }
