param([switch]$Test, [string]$QemuDir = '', [string]$Fixtures, [switch]$DiskRoot, [string]$Layers, [string[]]$Cpu = 'max')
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
& cargo build --locked --release -p rusnux-boot-x86 --bin BOOTX64 --target x86_64-unknown-uefi --features $featureArg
if ($LASTEXITCODE) { throw 'UEFI build failed' }
Copy-Item "$root\target\x86_64-unknown-uefi\release\BOOTX64.efi" "$boot\BOOTX64.EFI" -Force
if (!$Test) { return }
$qemuExe = $null
if ($QemuDir) {
    $candidate = Join-Path $QemuDir 'qemu-system-x86_64.exe'
    if (-not (Test-Path -LiteralPath $candidate)) {
        $candidate = Join-Path $QemuDir 'qemu-system-x86_64'
    }
    if (Test-Path -LiteralPath $candidate) { $qemuExe = $candidate }
} elseif ($env:QEMU_DIR) {
    $QemuDir = $env:QEMU_DIR
    $candidate = Join-Path $QemuDir 'qemu-system-x86_64.exe'
    if (-not (Test-Path -LiteralPath $candidate)) {
        $candidate = Join-Path $QemuDir 'qemu-system-x86_64'
    }
    if (Test-Path -LiteralPath $candidate) { $qemuExe = $candidate }
} elseif ($env:QEMU_SYSTEM_X86_64) {
    $qemuExe = $env:QEMU_SYSTEM_X86_64
    $QemuDir = Split-Path -Parent $qemuExe
} else {
    $cmd = Get-Command qemu-system-x86_64 -ErrorAction SilentlyContinue
    if ($cmd) {
        $qemuExe = $cmd.Source
        $QemuDir = Split-Path -Parent $qemuExe
    } elseif ($env:ProgramFiles) {
        $candidate = Join-Path $env:ProgramFiles 'qemu\qemu-system-x86_64.exe'
        if (Test-Path -LiteralPath $candidate) {
            $qemuExe = $candidate
            $QemuDir = Split-Path -Parent $qemuExe
        }
    }
}
if (-not $qemuExe) {
    throw 'qemu-system-x86_64 not found. Pass -QemuDir, set QEMU_DIR or QEMU_SYSTEM_X86_64, or add QEMU to PATH.'
}
$codeCandidates = @($env:RUSNUX_OVMF_CODE)
$varsCandidates = @($env:RUSNUX_OVMF_VARS)
if ($QemuDir) {
    $codeCandidates += @(
        (Join-Path $QemuDir 'share\edk2-x86_64-code.fd'),
        (Join-Path (Split-Path -Parent $QemuDir) 'share\qemu\edk2-x86_64-code.fd')
    )
    $varsCandidates += @(
        (Join-Path $QemuDir 'share\edk2-i386-vars.fd'),
        (Join-Path (Split-Path -Parent $QemuDir) 'share\qemu\edk2-i386-vars.fd')
    )
}
$codeCandidates += @('/usr/share/OVMF/OVMF_CODE_4M.fd', '/usr/share/OVMF/OVMF_CODE.fd', '/usr/share/edk2/x64/OVMF_CODE.4m.fd')
$varsCandidates += @('/usr/share/OVMF/OVMF_VARS_4M.fd', '/usr/share/OVMF/OVMF_VARS.fd', '/usr/share/edk2/x64/OVMF_VARS.4m.fd')
$fwCode = $codeCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
$fwVars = $varsCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
if (-not $fwCode -or -not $fwVars) {
    throw 'EDK2/OVMF firmware files not found. Set RUSNUX_OVMF_CODE/RUSNUX_OVMF_VARS or install QEMU with EDK2.'
}
$log = Join-Path $out 'serial.log'
Set-Content -LiteralPath $log -Value '' -NoNewline
Copy-Item $fwVars (Join-Path $out 'vars.fd') -Force
$options = @(
    "-machine q35 -cpu $($Cpu -join ',') -m 512 -nic none -display none -monitor none -no-reboot"
    "-drive `"if=pflash,format=raw,readonly=on,file=$fwCode`""
    '-drive if=pflash,format=raw,file=vars.fd'
    '-drive format=raw,snapshot=on,file=fat:ro:esp -serial file:serial.log'
)
& $qemuExe --version | Set-Content -LiteralPath (Join-Path $out 'qemu-version.txt')
$proc = Start-Process $qemuExe -WorkingDirectory $out -ArgumentList $options -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $out 'qemu.log')
try {
    for ($i = 0; $i -lt 450; $i++) {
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
