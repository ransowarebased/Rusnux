param(
    [ValidateSet("", "generic", "qemu-virt", "sm6125-ginkgo", "all")]
    [string]$Board = "",
    [switch]$Release,
    [switch]$PackBootImg,
    [switch]$Android,
    [ValidateSet("Reset", "Heartbeat", "Wdt", "El0")]
    [string]$RecoveryTest
)

$ErrorActionPreference = "Stop"
if ($RecoveryTest -and ($Android -or -not $PackBootImg)) {
    throw "-RecoveryTest requires -PackBootImg and cannot be combined with -Android."
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RepoRoot "out"
$ObjCopy = "llvm-objcopy"
$ReadElf = "llvm-readelf"
$MkBootImg = Join-Path $RepoRoot "..\devices\redminote8\tools\mkbootimg.py"
$StockDtb = Join-Path $RepoRoot "..\devices\redminote8\work\stock_boot\dtb"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Compress-GzipFile {
    param([string]$InputPath, [string]$OutputPath)
    $InBytes = [System.IO.File]::ReadAllBytes($InputPath)
    $Fs = [System.IO.File]::Create($OutputPath)
    try {
        $Gz = New-Object System.IO.Compression.GZipStream($Fs, [System.IO.Compression.CompressionLevel]::Optimal)
        try {
            $Gz.Write($InBytes, 0, $InBytes.Length)
        } finally {
            $Gz.Dispose()
        }
    } finally {
        $Fs.Dispose()
    }
}

function Build-Kernel {
    Write-Host "=== Building unified Rusnux ARM64 Image ===" -ForegroundColor Cyan
    $CargoArgs = @("build", "-p", "rusnux", "--locked", "--target", "aarch64-unknown-none")
    if ($Release) {
        $CargoArgs += "--release"
        $ProfileDir = "release"
    } else {
        $ProfileDir = "debug"
    }

    Push-Location $RepoRoot
    try {
        & cargo @CargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed ($LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }

    $ElfSrc = Join-Path $RepoRoot "target\aarch64-unknown-none\$ProfileDir\rusnux"
    $ElfOut = Join-Path $OutDir "rusnux.elf"
    $ImgOut = Join-Path $OutDir "rusnux.Image"

    Copy-Item -Force $ElfSrc $ElfOut
    & $ObjCopy -O binary $ElfOut $ImgOut
    if ($LASTEXITCODE -ne 0) {
        throw "llvm-objcopy failed for ARM64"
    }

    # Verify ARM64 Image header ("ARM\x64" magic at offset 0x38).
    $Bytes = [System.IO.File]::ReadAllBytes($ImgOut)
    if ($Bytes.Length -lt 64) {
        throw "Image too small: $($Bytes.Length) bytes"
    }
    $Magic = [System.Text.Encoding]::ASCII.GetString($Bytes, 0x38, 4)
    $TextOffset = [System.BitConverter]::ToUInt64($Bytes, 0x08)
    $ImageSize = [System.BitConverter]::ToUInt64($Bytes, 0x10)
    $Flags = [System.BitConverter]::ToUInt64($Bytes, 0x18)

    if ($Magic -ne ("ARM" + [char]0x64)) {
        throw "Invalid ARM64 Image magic in $ImgOut"
    }

    Write-Host ("  ELF:   {0} ({1} bytes)" -f $ElfOut, (Get-Item $ElfOut).Length)
    Write-Host ("  Image: {0} ({1} bytes, text_offset=0x{2:x}, image_size=0x{3:x}, flags=0x{4:x})" -f $ImgOut, $Bytes.Length, $TextOffset, $ImageSize, $Flags)
    & $ReadElf -S $ElfOut | Select-Object -First 18

    # Default builds emit only generic out/rusnux.{Image,elf}.
    # Emit board-specific alias copies only when explicitly requested via -Board.
    if ($Board -eq "all") {
        foreach ($aliasName in @("qemu-virt", "sm6125-ginkgo")) {
            Copy-Item -Force $ImgOut (Join-Path $OutDir "rusnux-$aliasName.Image")
            Copy-Item -Force $ElfOut (Join-Path $OutDir "rusnux-$aliasName.elf")
        }
    } elseif ($Board -eq "qemu-virt" -or $Board -eq "sm6125-ginkgo") {
        Copy-Item -Force $ImgOut (Join-Path $OutDir "rusnux-$Board.Image")
        Copy-Item -Force $ElfOut (Join-Path $OutDir "rusnux-$Board.elf")
    }
    if ($PackBootImg) {
        if ($Board -eq "qemu-virt") {
            throw "-PackBootImg is board packaging for sm6125-ginkgo and cannot be used with -Board qemu-virt."
        }
        if ((Test-Path $MkBootImg) -and (Test-Path $StockDtb)) {
            $GzOut = Join-Path $OutDir "rusnux-sm6125-ginkgo.Image.gz"
            $BootOut = Join-Path $OutDir "rusnux-ginkgo-boot.img"
            if ($RecoveryTest) {
                $TestName = $RecoveryTest.ToLowerInvariant()
                $BootOut = Join-Path $OutDir "rusnux-ginkgo-$TestName-test.img"
            }
            Compress-GzipFile -InputPath $ImgOut -OutputPath $GzOut
            Write-Host ("  Gzip:  {0} ({1} bytes)" -f $GzOut, (Get-Item $GzOut).Length)
            $Cmdline = "console=ttyMSM0,115200n8 earlycon=msm_geni_serial,0x4a90000 androidboot.hardware=qcom androidboot.console=ttyMSM0"
            if ($Android) {
                $Cmdline = "$Cmdline root=PARTLABEL=system init=/system/bin/init PATH=/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin"
            } elseif ($RecoveryTest) {
                $Cmdline = "$Cmdline rusnux.$TestName-test=1"
            }
            Write-Host "  Packing RAM-test Android boot.img (sm6125-ginkgo board packaging, never auto-flashed)..." -ForegroundColor Yellow
            Write-Host "  Cmdline: $Cmdline" -ForegroundColor Cyan
            & python $MkBootImg `
                --kernel $GzOut `
                --dtb $StockDtb `
                --header_version 2 `
                --base 0x00000000 `
                --kernel_offset 0x00008000 `
                --ramdisk_offset 0x00000000 `
                --second_offset 0x00000000 `
                --tags_offset 0x00000100 `
                --dtb_offset 0x01f00000 `
                --pagesize 4096 `
                --os_version 11.0.0 `
                --os_patch_level 2022-02 `
                --cmdline $Cmdline `
                -o $BootOut
            if ($LASTEXITCODE -ne 0) {
                throw "mkbootimg.py failed"
            }
            Write-Host ("  Boot:  {0} ({1} bytes) -- validate with .\tools\boards\sm6125-ginkgo\boot-ginkgo-ram.ps1 -DryRun -BootImg '{0}'" -f $BootOut, (Get-Item $BootOut).Length)
        } else {
            throw "mkbootimg.py or stock DTB not found. No new boot image was packed."
        }
    }
}

Build-Kernel
Write-Host "=== Build complete ===" -ForegroundColor Green
