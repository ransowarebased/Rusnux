param(
    [int]$TimeoutSeconds = 10,
    [string]$Memory = "512M",
    [string]$Cpu = "cortex-a53"
)

# Preserve the original command line for existing development scripts.
& (Join-Path $PSScriptRoot "../tools/testing/run-qemu.ps1") @PSBoundParameters
