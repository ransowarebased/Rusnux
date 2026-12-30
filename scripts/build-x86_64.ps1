param([switch]$Test, [string]$QemuDir = 'D:\Programacao\qemu', [string]$Fixtures, [switch]$DiskRoot, [string]$Layers)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'out\x86_64'
$features = @('uefi-boot')
$marker = 'Rusnux x86_64 conventional RAM found, ExitBootServices OK'
if ($DiskRoot) {
    if ($Fixtures) { throw 'Select either -Fixtures or -DiskRoot' }
    if ($Test) { throw 'Use tools/testing/test-x86_64-storage.py for the disk-root boot test' }
    if (!$Layers) { $Layers = Join-Path $root 'tools\testing\x86_64\layers.txt' }
    $env:RUSNUX_SFS = (Resolve-Path $Layers).Path
    $out = Join-Path $out 'storage'
    $features = @('disk-root')
}
if ($Fixtures) {
    $out = Join-Path $out 'userspace'
    $features = @('userspace')
    $env:RUSNUX_X86_FIXTURES = (Resolve-Path $Fixtures).Path
    $marker = 'rusnux# '
}
$boot = New-Item -Force -ItemType Directory "$out\esp\EFI\BOOT"
$featureArg = ($features -join ',')
& cargo build --locked --release -p rusnux-arch-x86 --bin BOOTX64 --target x86_64-unknown-uefi --features $featureArg
if ($LASTEXITCODE) { throw 'UEFI build failed' }
Copy-Item "$root\target\x86_64-unknown-uefi\release\BOOTX64.efi" "$boot\BOOTX64.EFI" -Force
if (!$Test) { return }
$log = "$out\serial.log"
Set-Content -LiteralPath $log -Value '' -NoNewline
Copy-Item "$QemuDir\share\edk2-i386-vars.fd" "$out\vars.fd" -Force
$options = @(
    '-machine q35 -cpu max -m 512 -nic none -display none -monitor none -no-reboot'
    '-drive "if=pflash,format=raw,readonly=on,file=' + $QemuDir + '\share\edk2-x86_64-code.fd"'
    '-drive if=pflash,format=raw,file=vars.fd'
    '-drive format=raw,snapshot=on,file=fat:ro:esp -serial file:serial.log'
)
$proc = Start-Process "$QemuDir\qemu-system-x86_64.exe" -WorkingDirectory $out -ArgumentList $options -WindowStyle Hidden -PassThru -RedirectStandardError "$out\qemu.log"
try {
    for ($i = 0; $i -lt 150; $i++) {
        if ($proc.HasExited) { break }
        if (Select-String -Quiet -SimpleMatch $marker -Path $log) {
            Write-Output $marker
            return
        }
        if (Select-String -Quiet -Pattern 'FAULT|PANIC|FAILED' -CaseSensitive -Path $log) { break }
        Start-Sleep -Milliseconds 200
    }
    throw "Boot failed. Check $log and $out\qemu.log"
} finally {
    if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
    $proc.Dispose()
}
