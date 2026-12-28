param(
    [int]$TimeoutSeconds = 10,
    [string]$Memory = "512M",
    [string]$Cpu = "cortex-a53"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Qemu = if ($env:QEMU_SYSTEM_AARCH64) {
    $env:QEMU_SYSTEM_AARCH64
} elseif (Get-Command qemu-system-aarch64.exe -ErrorAction SilentlyContinue) {
    "qemu-system-aarch64.exe"
} else {
    "D:\Programacao\qemu\qemu-system-aarch64.exe"
}
$Image = Join-Path $RepoRoot "out\rusnux-qemu-virt.Image"
$LogOut = Join-Path $RepoRoot "out\qemu-boot.log"

if (-not (Test-Path $Image)) {
    throw "Image not found: $Image. Run .\tools\build.ps1 -Board qemu-virt first."
}

Write-Host "=== Booting rusnux in QEMU virt ($Cpu, $Memory) ===" -ForegroundColor Cyan
$ArgsList = @(
    "-M", "virt",
    "-cpu", $Cpu,
    "-m", $Memory,
    "-nographic",
    "-no-reboot",
    "-kernel", $Image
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
    Write-Warning "QEMU timed out after ${TimeoutSeconds}s (killed)."
}

$OutText = $StdOutTask.GetAwaiter().GetResult()
$ErrText = $StdErrTask.GetAwaiter().GetResult()
Set-Content -Path $LogOut -Value $OutText -Encoding UTF8

Write-Host "--- SERIAL OUTPUT ---"
Write-Host $OutText
if ($ErrText) {
    Write-Host "--- STDERR ---"
    Write-Host $ErrText
}

if ($OutText -notmatch "Rusnux v0\.1\.0") {
    throw "Boot banner missing from QEMU serial output!"
}
if (-not $OutText.Contains("[EL0] uname.sysname: Rusnux") -or
    -not $OutText.Contains("[EL0] ALL SYSCALL CHECKS PASSED!")) {
    throw "Missing Rusnux EL0 identity or syscall test results."
}
if ($OutText -match '(?m)(drv-test\S*|phase[0-9]+-test):[^\r\n]*=false') {
    throw "Driver or platform self-test failed."
}
if ($OutText -notmatch "\[SELFTEST\] ALL PASSED") {
    throw "Self-tests did not all pass in QEMU!"
}
Write-Host "=== QEMU boot verification PASSED ===" -ForegroundColor Green
