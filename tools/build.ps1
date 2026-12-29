param(
    [ValidateSet("", "generic", "qemu-virt", "sm6125-ginkgo", "all")]
    [string]$Board = "",
    [switch]$Release,
    [switch]$PackBootImg,
    [switch]$Android,
    [ValidateSet("Reset", "Heartbeat", "Wdt", "El0")]
    [string]$RecoveryTest
)

# Preserve the original command line for existing development scripts.
& (Join-Path $PSScriptRoot "../scripts/build.ps1") @PSBoundParameters
