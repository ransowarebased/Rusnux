<#
.SYNOPSIS
    Safe RAM-only boot helper for Rusnux on Redmi Note 8 (ginkgo / SM6125).

.DESCRIPTION
    Validates `out/rusnux-ginkgo-boot.img` (Android boot magic "ANDROID!",
    header version, page size, DTB payload, and embedded ARM64 kernel magic "ARM\x64")
    before optionally invoking `fastboot boot` (strictly RAM-only; this script
    NEVER runs `fastboot flash` or writes to eMMC).

    Default mode is `-DryRun`. Pass `-Execute` explicitly when the device is in
    fastboot mode and you are ready to run a temporary RAM-only boot test.

.EXAMPLE
    .\tools\boards\sm6125-ginkgo\boot-ginkgo-ram.ps1
    Validates the boot image without touching fastboot (default dry-run).

.EXAMPLE
    .\tools\boards\sm6125-ginkgo\boot-ginkgo-ram.ps1 -Execute
    Validates the boot image, checks connected fastboot devices, and executes
    `fastboot boot out/rusnux-ginkgo-boot.img`.
#>
[CmdletBinding()]
param(
    [string]$BootImg = "",
    [string]$Serial = "",
    [switch]$DryRun,
    [switch]$Execute
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..\..")
if ([string]::IsNullOrWhiteSpace($BootImg)) {
    $BootImg = Join-Path $RepoRoot "out\rusnux-ginkgo-boot.img"
}
$Fastboot = if ($env:FASTBOOT) {
    $env:FASTBOOT
} elseif ($fbCmd = Get-Command fastboot -ErrorAction SilentlyContinue) {
    $fbCmd.Source
} else {
    ""
}

if ($DryRun -and $Execute) {
    throw "Cannot specify both -DryRun and -Execute."
}

$DoExecute = $Execute.IsPresent -and (-not $DryRun.IsPresent)

Write-Host "=== Rusnux ginkgo RAM-only Boot Validator ===" -ForegroundColor Cyan
Write-Host "Target image: $BootImg"
Write-Host "Mode:         $(if ($DoExecute) { 'EXECUTE (fastboot boot — RAM only)' } else { 'DRY-RUN (no fastboot commands executed)' })"

if (-not (Test-Path -LiteralPath $BootImg)) {
    throw "Boot image not found: $BootImg. Build it first with: .\tools\build.ps1 -Board sm6125-ginkgo -PackBootImg"
}

$Bytes = [System.IO.File]::ReadAllBytes($BootImg)
if ($Bytes.Length -lt 4096) {
    throw "Boot image too small ($($Bytes.Length) bytes)."
}

# 1. Verify Android boot magic ("ANDROID!" at offset 0).
$BootMagic = [System.Text.Encoding]::ASCII.GetString($Bytes, 0, 8)
if ($BootMagic -ne "ANDROID!") {
    throw "Invalid Android boot magic: '$BootMagic' (expected 'ANDROID!')."
}

# 2. Parse Android boot image header fields (v0-v2 layout).
$KernelSize    = [System.BitConverter]::ToUInt32($Bytes, 8)
$KernelAddr    = [System.BitConverter]::ToUInt32($Bytes, 12)
$RamdiskSize   = [System.BitConverter]::ToUInt32($Bytes, 16)
$RamdiskAddr   = [System.BitConverter]::ToUInt32($Bytes, 20)
$SecondSize    = [System.BitConverter]::ToUInt32($Bytes, 24)
$SecondAddr    = [System.BitConverter]::ToUInt32($Bytes, 28)
$TagsAddr      = [System.BitConverter]::ToUInt32($Bytes, 32)
$PageSize      = [System.BitConverter]::ToUInt32($Bytes, 36)
$HeaderVersion = [System.BitConverter]::ToUInt32($Bytes, 40)
$OsVersionRaw  = [System.BitConverter]::ToUInt32($Bytes, 44)
$ProductName   = [System.Text.Encoding]::ASCII.GetString($Bytes, 48, 16).Trim([char]0)
$Cmdline       = [System.Text.Encoding]::ASCII.GetString($Bytes, 64, 512).Trim([char]0)

$OsVer = $OsVersionRaw -shr 11
$OsMajor = ($OsVer -shr 14) -band 0x7f
$OsMinor = ($OsVer -shr 7) -band 0x7f
$OsPatch = $OsVer -band 0x7f
$PatchYear = 2000 + (($OsVersionRaw -shr 4) -band 0x7f)
$PatchMonth = $OsVersionRaw -band 0x0f

$DtbSize = 0
$DtbAddr = 0
if ($HeaderVersion -ge 2) {
    $DtbSize = [System.BitConverter]::ToUInt32($Bytes, 1648)
    $DtbAddr = [System.BitConverter]::ToUInt64($Bytes, 1652)
}

Write-Host ""
Write-Host "Header Summary:" -ForegroundColor Green
Write-Host ("  file_size:      {0} bytes" -f $Bytes.Length)
Write-Host ("  boot_magic:     {0}" -f $BootMagic)
Write-Host ("  header_version: {0}" -f $HeaderVersion)
Write-Host ("  page_size:      {0}" -f $PageSize)
Write-Host ("  kernel_size:    {0} bytes (load addr 0x{1:x8})" -f $KernelSize, $KernelAddr)
Write-Host ("  ramdisk_size:   {0} bytes (load addr 0x{1:x8})" -f $RamdiskSize, $RamdiskAddr)
Write-Host ("  second_size:    {0} bytes (load addr 0x{1:x8})" -f $SecondSize, $SecondAddr)
Write-Host ("  tags_addr:      0x{0:x8}" -f $TagsAddr)
Write-Host ("  dtb_size:       {0} bytes (load addr 0x{1:x16})" -f $DtbSize, $DtbAddr)
Write-Host ("  os_version:     {0}.{1}.{2} (patch {3:d4}-{4:d2})" -f $OsMajor, $OsMinor, $OsPatch, $PatchYear, $PatchMonth)
Write-Host ("  product_name:   '{0}'" -f $ProductName)
Write-Host ("  cmdline:        {0}" -f $Cmdline)

# Sanity checks for ginkgo ABL compatibility.
if ($HeaderVersion -ne 2) {
    Write-Warning "Expected header_version=2 to match stock Redmi Note 8 boot.img (got $HeaderVersion)."
}
if ($PageSize -ne 4096) {
    throw "Unexpected page_size=$PageSize (expected 4096)."
}
if ($KernelSize -lt 64 -or ($PageSize + $KernelSize) -gt $Bytes.Length) {
    throw "Invalid kernel_size=$KernelSize for image length $($Bytes.Length)."
}
if ($HeaderVersion -ge 2 -and $DtbSize -eq 0) {
    Write-Warning "dtb_size is 0; ginkgo ABL expects a valid FDT blob for SM6125."
}

# 3. Verify embedded ARM64 Image magic ("ARM\x64" at offset 0x38).
$KernelOffset = [int]$PageSize
$Arm64Magic = [System.Text.Encoding]::ASCII.GetString($Bytes, $KernelOffset + 0x38, 4)
$ExpectedArm64 = "ARM" + [char]0x64
$IsGzip = ($Bytes[$KernelOffset] -eq 0x1F -and $Bytes[$KernelOffset + 1] -eq 0x8B)

if ($Arm64Magic -eq $ExpectedArm64) {
    $TextOffset = [System.BitConverter]::ToUInt64($Bytes, $KernelOffset + 0x08)
    $ImageSize  = [System.BitConverter]::ToUInt64($Bytes, $KernelOffset + 0x10)
    $Flags      = [System.BitConverter]::ToUInt64($Bytes, $KernelOffset + 0x18)
    Write-Host ("  kernel_format:  Uncompressed ARM64 Image (ARM\x64 OK, text_offset=0x{0:x}, image_size=0x{1:x}, flags=0x{2:x})" -f $TextOffset, $ImageSize, $Flags) -ForegroundColor Green
} elseif ($IsGzip) {
    $InStream = New-Object System.IO.MemoryStream($Bytes, $KernelOffset, [int]$KernelSize)
    $GzipStream = New-Object System.IO.Compression.GZipStream($InStream, [System.IO.Compression.CompressionMode]::Decompress)
    $OutStream = New-Object System.IO.MemoryStream
    try {
        $GzipStream.CopyTo($OutStream)
    } finally {
        $GzipStream.Dispose()
        $InStream.Dispose()
    }
    $RawKernel = $OutStream.ToArray()
    $OutStream.Dispose()
    if ($RawKernel.Length -lt 64) {
        throw "Decompressed gzip kernel too small ($($RawKernel.Length) bytes)."
    }
    $RawMagic = [System.Text.Encoding]::ASCII.GetString($RawKernel, 0x38, 4)
    if ($RawMagic -ne $ExpectedArm64) {
        throw "Decompressed gzip kernel missing ARM\x64 magic at offset 0x38."
    }
    $TextOffset = [System.BitConverter]::ToUInt64($RawKernel, 0x08)
    $ImageSize  = [System.BitConverter]::ToUInt64($RawKernel, 0x10)
    $Flags      = [System.BitConverter]::ToUInt64($RawKernel, 0x18)
    Write-Host ("  kernel_format:  Gzipped ARM64 Image (decompressed {0} bytes, ARM\x64 OK, text_offset=0x{1:x}, image_size=0x{2:x}, flags=0x{3:x})" -f $RawKernel.Length, $TextOffset, $ImageSize, $Flags) -ForegroundColor Green
} else {
    throw "Embedded kernel is neither uncompressed ARM64 Image (missing ARM\x64 magic at 0x38) nor gzip Image.gz."
}

Write-Host ""
Write-Host "Recovery Reminder (eMMC is NEVER modified):" -ForegroundColor Yellow
Write-Host "  Verify the reset-test image first. A broken Power key cannot be relied on."
Write-Host "  With button monitoring active, either volume key or Power requests reset."
Write-Host "  A full SoC freeze may prevent recovery even with the secondary CPU timer."
Write-Host "  To inspect ramoops after warm-rebooting, check /sys/fs/pstore/ or recovery."

if (-not $DoExecute) {
    Write-Host ""
    Write-Host "DRY-RUN complete. Re-run with -Execute while device is in fastboot mode to boot into RAM." -ForegroundColor Cyan
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Fastboot) -or -not (Test-Path -LiteralPath $Fastboot)) {
    throw "fastboot not found. Set FASTBOOT or add fastboot to PATH."
}

Write-Host ""
Write-Host "Checking connected fastboot devices..." -ForegroundColor Cyan
& $Fastboot devices
if ($LASTEXITCODE -ne 0) {
    throw "fastboot devices failed ($LASTEXITCODE)"
}

# Strictly RAM-only `fastboot boot` — NEVER `fastboot flash`.
$FbArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Serial)) {
    $FbArgs += @("-s", $Serial)
}
$FbArgs += @("boot", $BootImg)

Write-Host ("Executing: {0} {1}" -f $Fastboot, ($FbArgs -join " ")) -ForegroundColor Yellow
& $Fastboot @FbArgs
if ($LASTEXITCODE -ne 0) {
    throw "fastboot boot failed ($LASTEXITCODE)"
}

Write-Host "=== RAM-only boot image sent via fastboot boot ===" -ForegroundColor Green
Write-Host "Watch LCD top band for GREEN / CYAN / AMBER bars and 'RUSNUX SM6125/GINKGO EL1'."
