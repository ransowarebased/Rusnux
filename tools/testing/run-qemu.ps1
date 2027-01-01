param(
    [int]$TimeoutSeconds = 15,
    [string]$Memory = "512M",
    [string]$Cpu = "cortex-a53",
    [int]$Cpus = 4,
    [ValidateSet("2", "3", "both")]
    [string]$GicVersion = "both"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Qemu = if ($env:QEMU_SYSTEM_AARCH64) {
    $env:QEMU_SYSTEM_AARCH64
} elseif ($cmd = Get-Command qemu-system-aarch64 -ErrorAction SilentlyContinue) {
    $cmd.Source
} elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles "qemu\qemu-system-aarch64.exe"))) {
    Join-Path $env:ProgramFiles "qemu\qemu-system-aarch64.exe"
} else {
    throw "qemu-system-aarch64 not found. Set QEMU_SYSTEM_AARCH64 or add QEMU to PATH."
}
$Image = Join-Path $RepoRoot "out\rusnux.Image"
$LogOut = Join-Path $RepoRoot "out\qemu-boot.log"
$RusnuxOsRoot = Join-Path (Split-Path -Parent $RepoRoot) "Rusnux OS"
$SmokeInitrd = Join-Path $RusnuxOsRoot "out\init-smoke.cpio"
$SmokePacker = Join-Path $RusnuxOsRoot "scripts\pack-init-smoke.py"

if (-not (Test-Path $Image)) {
    throw "Image not found: $Image. Run .\scripts\build.ps1 first."
}
if (-not (Test-Path $SmokePacker)) {
    throw "Rusnux OS init-smoke packer not found: $SmokePacker"
}
& python $SmokePacker
if ($LASTEXITCODE -ne 0) {
    throw "Failed to build Rusnux OS init-smoke initramfs."
}

$GicVersions = if ($GicVersion -eq "both") { @("2", "3") } else { @($GicVersion) }
$AllLogs = @()

foreach ($Ver in $GicVersions) {
    $Machine = if ($Ver -eq "3") { "virt,gic-version=3" } else { "virt" }
    Write-Host "=== Booting rusnux in QEMU $Machine ($Cpu, -smp $Cpus, $Memory) ===" -ForegroundColor Cyan
    $ArgsList = @(
        "-M", $Machine,
        "-cpu", $Cpu,
        "-smp", "$Cpus",
        "-m", $Memory,
        "-nographic",
        "-no-reboot",
        "-nic", "none",
        "-kernel", $Image,
        "-initrd", $SmokeInitrd,
        "-append", "rusnux.el0-probe=1"
    )

    $ProcInfo = New-Object System.Diagnostics.ProcessStartInfo
    $ProcInfo.FileName = $Qemu
    $ProcInfo.Arguments = (($ArgsList | ForEach-Object { '"' + $_ + '"' }) -join " ")
    $ProcInfo.RedirectStandardOutput = $true
    $ProcInfo.RedirectStandardError = $true
    $ProcInfo.UseShellExecute = $false
    $ProcInfo.CreateNoWindow = $true

    $Proc = New-Object System.Diagnostics.Process
    $Proc.StartInfo = $ProcInfo
    $null = $Proc.Start()

    $StdOutTask = $Proc.StandardOutput.ReadToEndAsync()
    $StdErrTask = $Proc.StandardError.ReadToEndAsync()

    $Exited = $Proc.WaitForExit($TimeoutSeconds * 1000)
    if (-not $Exited) {
        $Proc.Kill()
        $null = $Proc.WaitForExit(2000)
        throw "QEMU ($Machine) timed out after ${TimeoutSeconds}s (killed)."
    }
    if ($Proc.ExitCode -ne 0) {
        throw "QEMU ($Machine) failed: $($StdErrTask.GetAwaiter().GetResult())"
    }

    $OutText = $StdOutTask.GetAwaiter().GetResult()
    $ErrText = $StdErrTask.GetAwaiter().GetResult()
    $AllLogs += "=== $Machine ==="
    $AllLogs += $OutText

    Write-Host "--- SERIAL OUTPUT ($Machine) ---"
    Write-Host $OutText
    if ($ErrText) {
        Write-Host "--- STDERR ($Machine) ---"
        Write-Host $ErrText
    }

    if ($OutText -notmatch "Rusnux v0\.1\.0") {
        throw "Boot banner missing from QEMU ($Machine) serial output!"
    }
    if ($Ver -eq "3" -and $OutText -notmatch "GICv3=") {
        throw "GICv3 was not detected under $Machine!"
    }
    if ($Ver -eq "3" -and (
        -not $OutText.Contains("virtual PPI=27 ticks=2 verified=true") -or
        -not $OutText.Contains("EL0 SYS_EXIT verified") -or
        -not $OutText.Contains("EL0 timeout verified"))) {
        throw "Missing timer or EL0 recovery test results."
    }
    if ($Ver -eq "2" -and $OutText -notmatch "GICv2=") {
        throw "GICv2 was not detected under $Machine!"
    }
    if ($Cpus -gt 1 -and (
        -not $OutText.Contains("online=$Cpus ") -or
        -not $OutText.Contains("PASS ipi_selftest online=$Cpus"))) {
        throw "SMP bring-up or IPI selftest failed under $Machine (-smp $Cpus)!"
    }
    if (-not $OutText.Contains("[EL0] uname.sysname: Rusnux") -or
        -not $OutText.Contains("[EL0] ALL SYSCALL CHECKS PASSED!")) {
        throw "Missing Rusnux EL0 identity or syscall test results ($Machine)."
    }
    if ($OutText -match '(?m)(drv-test\S*|phase[0-9]+-test):[^\r\n]*=false') {
        throw "Driver or platform self-test failed ($Machine)."
    }
    if ($OutText -notmatch "\[SELFTEST\] ALL PASSED") {
        throw "Self-tests did not all pass in QEMU ($Machine)!"
    }
    Write-Host "=== QEMU $Machine verification PASSED ===" -ForegroundColor Green
}

if ($GicVersions -contains "3") {
    & python (Join-Path $PSScriptRoot "test-recovery.py") $Qemu $Image --initrd $SmokeInitrd
    if ($LASTEXITCODE -ne 0) { throw "Independent reset regression failed." }
}

Set-Content -Path $LogOut -Value ($AllLogs -join "`r`n") -Encoding UTF8
