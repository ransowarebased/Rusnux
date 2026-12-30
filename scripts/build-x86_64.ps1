param([switch]$Test, [string]$QemuDir = 'D:\Programacao\qemu', [string]$Fixtures)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'out\x86_64'
$flags = @()
$marker = 'Rusnux x86_64 conventional RAM found, ExitBootServices OK'
if ($Fixtures) {
    $out = Join-Path $out 'userspace'
    $flags = @('--cfg','userspace')
    $env:RUSNUX_X86_FIXTURES = (Resolve-Path $Fixtures).Path
    $marker = 'rusnux# '
}
$boot = New-Item -Force -ItemType Directory "$out\esp\EFI\BOOT"
& rustc --edition 2024 -Dwarnings --target x86_64-unknown-uefi -O @flags "$root\arch\x86\boot\efi.rs" -o "$boot\BOOTX64.EFI"
if ($LASTEXITCODE) { throw 'UEFI build failed' }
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
