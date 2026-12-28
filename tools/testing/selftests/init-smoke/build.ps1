<#
.SYNOPSIS
    Build the standalone AArch64 ELF64 EL0 init-smoke binary for rusnux.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = $PSScriptRoot,
    [switch]$Inspect
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LlvmBin   = Split-Path -Parent (Get-Command clang.exe -CommandType Application | Select-Object -First 1).Source
$Clang     = Join-Path $LlvmBin 'clang.exe'
$Lld       = Join-Path $LlvmBin 'ld.lld.exe'
$ReadElf   = Join-Path $LlvmBin 'llvm-readelf.exe'
$ObjDump   = Join-Path $LlvmBin 'llvm-objdump.exe'
$Nm        = Join-Path $LlvmBin 'llvm-nm.exe'

$Src    = Join-Path $ScriptDir 'init.S'
$Linker = Join-Path $ScriptDir 'init.ld'
$Obj    = Join-Path $OutputDir 'init_smoke.o'
$OutElf = Join-Path $OutputDir 'init_smoke.elf'

Write-Host "[init-smoke] Assembling $Src..."
& $Clang -target aarch64-none-elf -ffreestanding -nostdlib -fno-PIC -c $Src -o $Obj
if ($LASTEXITCODE -ne 0) {
    throw "clang failed with exit code $LASTEXITCODE"
}

Write-Host "[init-smoke] Linking $OutElf..."
& $Lld -static -nostdlib --gc-sections -z max-page-size=4096 -z common-page-size=4096 -T $Linker $Obj -o $OutElf
if ($LASTEXITCODE -ne 0) {
    throw "ld.lld failed with exit code $LASTEXITCODE"
}

Remove-Item -Path $Obj -Force -ErrorAction SilentlyContinue

$size = (Get-Item $OutElf).Length
Write-Host "[init-smoke] Built $OutElf ($size bytes)"

if ($Inspect) {
    Write-Host "`n=== llvm-readelf -h -l -S -r ==="
    & $ReadElf -h -l -S -r $OutElf
    Write-Host "`n=== llvm-nm -u (undefined symbols) ==="
    & $Nm -u $OutElf
    Write-Host "`n=== llvm-objdump -d ==="
    & $ObjDump -d $OutElf
}
