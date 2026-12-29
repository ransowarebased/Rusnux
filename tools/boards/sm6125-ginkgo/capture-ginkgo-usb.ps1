<#
.SYNOPSIS
    Safe RAM-only USB CDC-ACM live boot log capture wrapper for Rusnux on ginkgo (SM6125).

.DESCRIPTION
    Captures live USB serial console logs emitted by Rusnux after a RAM-only
    `fastboot boot` via `tools/boards/sm6125-ginkgo/boot-ginkgo-ram.ps1 -Execute`.
    This script NEVER runs `fastboot flash` and NEVER modifies eMMC.

    Modes:
      -DryRun   (default): Checks helper scripts, boot.img, Python, adb/fastboot,
                and lists existing COM ports without touching the device.
      -Execute: Snapshots COM ports, ensures device is in fastboot (via
                `adb reboot bootloader` if currently in Android), invokes
                `tools/boards/sm6125-ginkgo/boot-ginkgo-ram.ps1 -Execute` (strictly `fastboot boot`),
                polls every 100ms (up to 45s, or `-WaitSeconds`) for a new COMx port
                or VID_1D6B&PID_0104 / Rusnux USB device, diffs all USB\* PnP
                events, and immediately streams output via `tools/read-usb-log.py`.
                If no COMx appears, waits up to 75s total from `fastboot boot` start
                for adb to return and decodes the timing-encoded telemetry beacon
                from `/proc/uptime`.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools/boards/sm6125-ginkgo/capture-ginkgo-usb.ps1 -DryRun

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools/boards/sm6125-ginkgo/capture-ginkgo-usb.ps1 -Execute
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Execute,
    [string]$Serial = $env:ANDROID_SERIAL,
    [string]$BootImg = "",
    [string]$OutLog = "",
    [int]$Baud = 115200,
    [Alias("WaitSeconds")]
    [int]$DetectTimeoutSecs = 45,
    [int]$ReadTimeoutSecs = 25,
    [int]$PollIntervalMs = 100,
    [int]$AdbReturnTimeoutSecs = 75,
    [double]$AblOverheadSecs = 11.0
)

$ErrorActionPreference = "Stop"

if ($DryRun -and $Execute) {
    throw "Cannot specify both -DryRun and -Execute."
}

$DoExecute = $Execute.IsPresent -and (-not $DryRun.IsPresent)

$RepoRoot     = Resolve-Path (Join-Path $PSScriptRoot "..\..\..")
$BootScript   = Join-Path $PSScriptRoot "boot-ginkgo-ram.ps1"
$ReaderScript = Join-Path $RepoRoot "tools\read-usb-log.py"

if ([string]::IsNullOrWhiteSpace($BootImg)) {
    $BootImg = Join-Path $RepoRoot "out\rusnux-ginkgo-boot.img"
}
if ([string]::IsNullOrWhiteSpace($OutLog)) {
    $OutLog = Join-Path $RepoRoot "out\ginkgo-usb-boot.log"
}

function Resolve-ToolPath {
    param(
        [string]$Preferred,
        [string]$FallbackName
    )
    if (Test-Path -LiteralPath $Preferred) {
        return $Preferred
    }
    $cmd = Get-Command $FallbackName -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    return ""
}

$Python   = Resolve-ToolPath -Preferred "D:\Programacao\Python\python.exe" -FallbackName "python"
$Adb      = Resolve-ToolPath -Preferred "D:\Programacao\Android\android-sdk-local\platform-tools\adb.exe" -FallbackName "adb"
$Fastboot = Resolve-ToolPath -Preferred "D:\Programacao\Android\android-sdk-local\platform-tools\fastboot.exe" -FallbackName "fastboot"

function Get-ComPortSnapshot {
    $ports = @()
    try {
        $raw = [System.IO.Ports.SerialPort]::GetPortNames()
        if ($null -ne $raw) {
            $ports = @($raw | ForEach-Object { $_.ToString().Trim().ToUpperInvariant() } | Where-Object { $_ -ne "" } | Sort-Object -Unique)
        }
    } catch {
        $ports = @()
    }

    $pnp = @()
    try {
        $found = Get-PnpDevice -Class Ports -ErrorAction SilentlyContinue
        if ($null -ne $found) {
            $pnp = @($found)
        }
    } catch {
        $pnp = @()
    }

    return [PSCustomObject]@{
        Ports = $ports
        Pnp   = $pnp
    }
}

function Get-UsbPnpSnapshot {
    $map = @{}
    try {
        $devices = Get-PnpDevice -PresentOnly -InstanceId 'USB\*' -ErrorAction SilentlyContinue
        if ($null -ne $devices) {
            foreach ($dev in $devices) {
                $inst = [string]$dev.InstanceId
                if ([string]::IsNullOrWhiteSpace($inst)) {
                    continue
                }
                $map[$inst] = [PSCustomObject]@{
                    InstanceId   = $inst
                    Status       = [string]$dev.Status
                    Class        = [string]$dev.Class
                    FriendlyName = [string]$dev.FriendlyName
                }
            }
        }
    } catch {
        $map = @{}
    }
    return $map
}

function Get-DiagnosticUsbPnp {
    $foundUsb = @()
    try {
        $devices = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue
        if ($null -ne $devices) {
            foreach ($dev in $devices) {
                $inst = [string]$dev.InstanceId
                $name = [string]$dev.FriendlyName
                $stat = [string]$dev.Status
                $cls  = [string]$dev.Class
                if ($inst -match 'VID_1D6B|VID_18D1' -or
                    $name -match 'Rusnux' -or
                    ($stat -eq 'Error' -and ($cls -eq 'USB' -or $cls -eq 'Ports' -or $cls -eq '' -or $inst -match '^USB\\'))) {
                    $foundUsb += $dev
                }
            }
        }
    } catch {
        $foundUsb = @()
    }
    return $foundUsb
}

function Extract-ComPortFromName {
    param([string]$FriendlyName)
    if ([string]::IsNullOrWhiteSpace($FriendlyName)) {
        return ""
    }
    if ($FriendlyName -match '\((COM\d+)\)') {
        return $Matches[1].ToUpperInvariant()
    }
    return ""
}

function Get-FastbootSerials {
    if ([string]::IsNullOrWhiteSpace($Fastboot)) {
        return @()
    }
    $out = & $Fastboot devices 2>$null
    $serials = @()
    foreach ($line in @($out)) {
        if ($line -match '^\s*(\S+)\s+fastboot\b') {
            $serials += $Matches[1]
        }
    }
    return $serials
}

function Get-AdbDevices {
    if ([string]::IsNullOrWhiteSpace($Adb)) {
        return @()
    }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $Adb devices 2>&1
    } finally {
        $ErrorActionPreference = $prev
    }
    $items = @()
    foreach ($line in @($out)) {
        $s = "$line".Trim()
        if ($s -match '^(\S+)\s+(device|recovery|sideload)$') {
            $items += [PSCustomObject]@{
                Serial = $Matches[1]
                State  = $Matches[2]
            }
        }
    }
    return $items
}

function Format-Sec {
    param($Value)
    if ($null -eq $Value) {
        return "n/a"
    }
    return ([double]$Value).ToString("0.000", [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-TelemetryBucket {
    param([double]$DwellSecs)
    if ($DwellSecs -lt 1.0) {
        return "crash/SError/panic (2s emergency reset)"
    } elseif ($DwellSecs -lt 4.0) {
        return "phy_ok=0 (init_qusb2_phy returned false)"
    } elseif ($DwellSecs -lt 8.0) {
        return "stage=0 (probe_id failed)"
    } elseif ($DwellSecs -lt 12.0) {
        return "stage=1 (halt failed)"
    } elseif ($DwellSecs -lt 16.0) {
        return "stage=2 (evt_ring failed)"
    } elseif ($DwellSecs -lt 20.0) {
        return "stage=3 (ep0_cmd failed)"
    } elseif ($DwellSecs -lt 24.0) {
        return "stage=4 (arm_ep0_setup failed)"
    } elseif ($DwellSecs -lt 29.0) {
        return "stage=5 (halt_timed_out=1, RUN_STOP=1)"
    } else {
        return "stage=5 (halt_timed_out=0, clean RUN_STOP=1!)"
    }
}

function Get-AdbProcUptimeSecs {
    param([string]$Target)
    if ([string]::IsNullOrWhiteSpace($Adb)) {
        return $null
    }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $raw = ""
    try {
        $argsList = @()
        if (-not [string]::IsNullOrWhiteSpace($Target)) {
            $argsList += @("-s", $Target)
        }
        $argsList += @("shell", "cat", "/proc/uptime")
        $raw = ((& $Adb @argsList 2>&1) -join " ").Trim()
    } catch {
        $raw = ""
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($raw -match '^\s*(\d+(?:\.\d+)?)') {
        return [double]::Parse($Matches[1], [System.Globalization.CultureInfo]::InvariantCulture)
    }
    return $null
}

function Show-ComSnapshot {
    param($Snapshot, [string]$Label)
    $portList = if ($Snapshot.Ports.Count -gt 0) { $Snapshot.Ports -join ", " } else { "(none)" }
    Write-Host "$Label SerialPort::GetPortNames(): $portList"
    if ($Snapshot.Pnp.Count -gt 0) {
        foreach ($d in $Snapshot.Pnp) {
            Write-Host ("  [PnP Ports] Status={0} Name='{1}' Id={2}" -f $d.Status, $d.FriendlyName, $d.InstanceId)
        }
    } else {
        Write-Host "  [PnP Ports] (none)"
    }
}

Write-Host "=== Rusnux ginkgo RAM-only USB Log Capture ===" -ForegroundColor Cyan
Write-Host "Mode:          $(if ($DoExecute) { 'EXECUTE (RAM-only fastboot boot + live USB capture)' } else { 'DRY-RUN (no device reboot, no fastboot commands)' })"
Write-Host "Target Serial: $(if ([string]::IsNullOrWhiteSpace($Serial)) { '(auto)' } else { $Serial })"
Write-Host "Boot Image:    $BootImg"
Write-Host "Output Log:    $OutLog"
Write-Host "Baud / Time:   $Baud baud | detect=${DetectTimeoutSecs}s | read=${ReadTimeoutSecs}s | poll=${PollIntervalMs}ms | adb_return=${AdbReturnTimeoutSecs}s | abl_overhead=$(Format-Sec $AblOverheadSecs)s"
Write-Host ""

# Validate required scripts, boot image, and tools.
$ChecksOk = $true
$RequiredItems = @(
    @{ Name = "boot-ginkgo-ram.ps1"; Path = $BootScript },
    @{ Name = "read-usb-log.py";     Path = $ReaderScript },
    @{ Name = "boot.img";            Path = $BootImg },
    @{ Name = "python";              Path = $Python },
    @{ Name = "fastboot";            Path = $Fastboot },
    @{ Name = "adb";                 Path = $Adb }
)

foreach ($item in $RequiredItems) {
    if (-not [string]::IsNullOrWhiteSpace($item.Path) -and (Test-Path -LiteralPath $item.Path)) {
        if ($item.Name -eq "boot.img") {
            $len = (Get-Item -LiteralPath $item.Path).Length
            Write-Host ("  [OK] {0,-20} {1} ({2} bytes)" -f $item.Name, $item.Path, $len) -ForegroundColor Green
        } else {
            Write-Host ("  [OK] {0,-20} {1}" -f $item.Name, $item.Path) -ForegroundColor Green
        }
    } else {
        Write-Host ("  [MISSING] {0,-15} {1}" -f $item.Name, $item.Path) -ForegroundColor Red
        $ChecksOk = $false
    }
}

if (-not [string]::IsNullOrWhiteSpace($Python) -and (Test-Path -LiteralPath $Python)) {
    $pyVer = (& $Python --version 2>&1) -join " "
    $hasPySerial = $false
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & $Python -c "import serial" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $hasPySerial = $true
        }
    } catch {
        $hasPySerial = $false
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $backendNote = if ($hasPySerial) { "pyserial installed" } else { "stdlib Win32 ctypes fallback" }
    Write-Host ("  [INFO] Python runtime:  {0} ({1})" -f $pyVer.Trim(), $backendNote) -ForegroundColor Cyan
}

Write-Host ""
$Baseline = Get-ComPortSnapshot
Show-ComSnapshot -Snapshot $Baseline -Label "Existing COM ports:"
$BaselineUsb = Get-UsbPnpSnapshot
Write-Host ("Baseline USB\* PnP devices: {0}" -f $BaselineUsb.Count)
if ($BaselineUsb.Count -gt 0) {
    foreach ($d in ($BaselineUsb.Values | Sort-Object InstanceId)) {
        Write-Host ("  [USB] Status={0} Class={1} Name='{2}' Id={3}" -f $d.Status, $d.Class, $d.FriendlyName, $d.InstanceId)
    }
}

if (-not $DoExecute) {
    Write-Host ""
    Write-Host "Planned -Execute action (RAM-only, NEVER runs fastboot flash):" -ForegroundColor Yellow
    Write-Host "  1. Snapshot COM ports + all present USB\* PnP devices"
    Write-Host "  2. If $Serial is in Android (adb), run: adb -s $Serial reboot bootloader"
    Write-Host "  3. Run: $BootScript -BootImg `"$BootImg`" -Serial `"$Serial`" -Execute"
    Write-Host "  4. Poll COMx every ${PollIntervalMs}ms and diff all USB\* PnP devices (add/remove/status change) up to ${DetectTimeoutSecs}s"
    Write-Host "  5. Stream: $Python `"$ReaderScript`" --port <COMx> --baud $Baud --out-log `"$OutLog`" --timeout-secs $ReadTimeoutSecs"
    Write-Host "  6. On no COMx: wait up to ${AdbReturnTimeoutSecs}s from fastboot boot start for adb '$Serial', read /proc/uptime, decode timing telemetry bucket (ABL overhead=$(Format-Sec $AblOverheadSecs)s)"
    if (-not $ChecksOk) {
        throw "Dry-run prerequisite check failed (see [MISSING] items above)."
    }
    Write-Host ""
    Write-Host "DRY-RUN complete. No device was contacted, rebooted, or modified." -ForegroundColor Cyan
    exit 0
}

if (-not $ChecksOk) {
    throw "Cannot execute: missing required script, image, or tool (see [MISSING] items above)."
}

# Step 2: Locate device in fastboot or reboot from Android via adb.
$TargetSerial = $Serial
$FbSerials = @(Get-FastbootSerials)
$InFastboot = $false
if (-not [string]::IsNullOrWhiteSpace($TargetSerial)) {
    if ($FbSerials -contains $TargetSerial) {
        $InFastboot = $true
    }
} elseif ($FbSerials.Count -gt 1) {
    throw "Multiple fastboot devices. Specify -Serial to choose one."
} elseif ($FbSerials.Count -eq 1) {
    $TargetSerial = $FbSerials[0]
    $InFastboot = $true
}

if ($InFastboot) {
    Write-Host "Device '$TargetSerial' is already in fastboot mode." -ForegroundColor Green
} else {
    $AdbList = @(Get-AdbDevices)
    $AdbTarget = $null
    if (-not [string]::IsNullOrWhiteSpace($TargetSerial)) {
        $AdbTarget = $AdbList | Where-Object { $_.Serial -eq $TargetSerial } | Select-Object -First 1
    } elseif ($AdbList.Count -gt 1) {
        throw "Multiple adb devices. Specify -Serial to choose one."
    } elseif ($AdbList.Count -eq 1) {
        $AdbTarget = $AdbList[0]
        $TargetSerial = $AdbTarget.Serial
    }

    if ($null -eq $AdbTarget) {
        throw "Device '$TargetSerial' not found in fastboot or adb (fastboot=[$($FbSerials -join ', ')], adb=[$(($AdbList | ForEach-Object { "$($_.Serial):$($_.State)" }) -join ', ')])."
    }

    Write-Host "Device '$TargetSerial' found in adb ($($AdbTarget.State)). Rebooting to bootloader..." -ForegroundColor Yellow
    & $Adb -s $TargetSerial reboot bootloader
    if ($LASTEXITCODE -ne 0) {
        throw "adb reboot bootloader failed ($LASTEXITCODE)."
    }

    $fbSw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($fbSw.Elapsed.TotalSeconds -lt 25) {
        Start-Sleep -Milliseconds 300
        $FbSerials = @(Get-FastbootSerials)
        if ($FbSerials -contains $TargetSerial) {
            $InFastboot = $true
            break
        }
    }
    if (-not $InFastboot) {
        throw "Timed out waiting for '$TargetSerial' to appear in fastboot mode."
    }
    Write-Host ("Device '{0}' entered fastboot in {1:n1}s." -f $TargetSerial, $fbSw.Elapsed.TotalSeconds) -ForegroundColor Green
}

# Re-snapshot baseline right before boot in case anything changed during reboot.
$Baseline = Get-ComPortSnapshot
$BaselineSet = @{}
foreach ($p in $Baseline.Ports) {
    $BaselineSet[$p] = $true
}
$BaselineUsb = Get-UsbPnpSnapshot
$PrevUsb = $BaselineUsb
Write-Host ("Pre-boot USB\* baseline count: {0}" -f $BaselineUsb.Count) -ForegroundColor Cyan

# Step 3: Launch strictly RAM-only boot helper (NEVER fastboot flash).
Write-Host ""
Write-Host "Launching RAM-only boot helper (fastboot boot)..." -ForegroundColor Yellow
$BootSw = [System.Diagnostics.Stopwatch]::StartNew()
& $BootScript -BootImg $BootImg -Serial $TargetSerial -Execute
if ($LASTEXITCODE -ne 0) {
    throw "boot-ginkgo-ram.ps1 -Execute failed ($LASTEXITCODE)."
}
$t_fastboot_done_s = $BootSw.Elapsed.TotalSeconds
$t_pid_d00d_rem_s = $null
Write-Host ("fastboot boot completed at t={0}s" -f (Format-Sec $t_fastboot_done_s)) -ForegroundColor Cyan

# Step 4: Poll every 100ms (up to DetectTimeoutSecs) for new COMx and diff ALL USB\* add/remove/change events.
Write-Host ""
Write-Host "Polling COMx every ${PollIntervalMs}ms + diffing all USB\* PnP devices (up to ${DetectTimeoutSecs}s)..." -ForegroundColor Cyan

$Sw = [System.Diagnostics.Stopwatch]::StartNew()
$DetectedPort = ""
$UsbEvents = New-Object System.Collections.Generic.List[string]
$SawTargetUsb = $false
$Tick = 0

while ($Sw.Elapsed.TotalSeconds -lt $DetectTimeoutSecs) {
    $Tick++

    # Fast COM port name poll every tick (~100ms).
    $NowPorts = @()
    try {
        $rawNow = [System.IO.Ports.SerialPort]::GetPortNames()
        if ($null -ne $rawNow) {
            $NowPorts = @($rawNow | ForEach-Object { $_.ToString().Trim().ToUpperInvariant() } | Where-Object { $_ -ne "" })
        }
    } catch {
        $NowPorts = @()
    }

    foreach ($p in $NowPorts) {
        if (-not $BaselineSet.ContainsKey($p)) {
            $DetectedPort = $p
            break
        }
    }
    if ($DetectedPort -ne "") {
        break
    }

    # Full USB\* PnP diff every 3rd tick (~300ms; query takes ~140ms) to catch every add/remove/change event.
    if (($Tick % 3) -eq 1) {
        $CurrUsb = Get-UsbPnpSnapshot
        $elapsed = $Sw.Elapsed.TotalSeconds

        # Newly added USB\* devices.
        foreach ($inst in $CurrUsb.Keys) {
            if (-not $PrevUsb.ContainsKey($inst)) {
                $d = $CurrUsb[$inst]
                $line = ("[{0,5:n2}s][USB +ADD] Status={1} Class={2} Name='{3}' Id={4}" -f $elapsed, $d.Status, $d.Class, $d.FriendlyName, $d.InstanceId)
                $UsbEvents.Add($line) | Out-Null
                $isTarget = ($d.InstanceId -match 'VID_1D6B&PID_0104' -or $d.FriendlyName -match 'Rusnux')
                $color = if ($isTarget) { "Green" } elseif ($d.Status -eq 'Error' -or $d.InstanceId -match 'VID_0000') { "Red" } else { "Yellow" }
                Write-Host "  $line" -ForegroundColor $color

                if ($isTarget -and (-not $SawTargetUsb)) {
                    $SawTargetUsb = $true
                    Write-Host ("  [{0,5:n2}s] Detected Rusnux USB gadget: '{1}' ({2})" -f $elapsed, $d.FriendlyName, $d.InstanceId) -ForegroundColor Green
                }
                $maybePort = Extract-ComPortFromName -FriendlyName $d.FriendlyName
                if ($maybePort -ne "" -and (-not $BaselineSet.ContainsKey($maybePort))) {
                    $DetectedPort = $maybePort
                }
            }
        }

        # Removed USB\* devices.
        foreach ($inst in $PrevUsb.Keys) {
            if (-not $CurrUsb.ContainsKey($inst)) {
                $d = $PrevUsb[$inst]
                if ($null -eq $t_pid_d00d_rem_s -and $d.InstanceId -match 'PID_D00D') {
                    $t_pid_d00d_rem_s = $BootSw.Elapsed.TotalSeconds
                }
                $line = ("[{0,5:n2}s][USB -REM] Status={1} Class={2} Name='{3}' Id={4}" -f $elapsed, $d.Status, $d.Class, $d.FriendlyName, $d.InstanceId)
                $UsbEvents.Add($line) | Out-Null
                Write-Host "  $line" -ForegroundColor DarkYellow
            }
        }

        # Status or FriendlyName changes on existing USB\* devices.
        foreach ($inst in $CurrUsb.Keys) {
            if ($PrevUsb.ContainsKey($inst)) {
                $old = $PrevUsb[$inst]
                $cur = $CurrUsb[$inst]
                if ($old.Status -ne $cur.Status -or $old.FriendlyName -ne $cur.FriendlyName -or $old.Class -ne $cur.Class) {
                    $line = ("[{0,5:n2}s][USB ~CHG] Status={1}->{2} Class={3} Name='{4}'->'{5}' Id={6}" -f $elapsed, $old.Status, $cur.Status, $cur.Class, $old.FriendlyName, $cur.FriendlyName, $cur.InstanceId)
                    $UsbEvents.Add($line) | Out-Null
                    $color = if ($cur.Status -eq 'Error') { "Red" } else { "Cyan" }
                    Write-Host "  $line" -ForegroundColor $color

                    $maybePort = Extract-ComPortFromName -FriendlyName $cur.FriendlyName
                    if ($maybePort -ne "" -and (-not $BaselineSet.ContainsKey($maybePort))) {
                        $DetectedPort = $maybePort
                    }
                }
            }
        }

        $PrevUsb = $CurrUsb
        if ($DetectedPort -ne "") {
            break
        }
    }

    Start-Sleep -Milliseconds $PollIntervalMs
}

if ($DetectedPort -eq "") {
    Write-Host ""
    Write-Host "No new COMx port appeared within ${DetectTimeoutSecs}s." -ForegroundColor Red
    Write-Host ("USB\* PnP change timeline ({0} event(s)):" -f $UsbEvents.Count) -ForegroundColor Yellow
    if ($UsbEvents.Count -gt 0) {
        foreach ($ev in $UsbEvents) {
            Write-Host "  $ev"
        }
    } else {
        Write-Host "  (no USB\* devices added, removed, or changed during window)"
    }
    Write-Host "Final diagnostic USB/PnP entries (VID_1D6B / VID_18D1 / Rusnux / Error):" -ForegroundColor Yellow
    $FinalDiag = @(Get-DiagnosticUsbPnp)
    if ($FinalDiag.Count -gt 0) {
        foreach ($d in $FinalDiag) {
            Write-Host ("  Status={0} Class={1} Name='{2}' Id={3}" -f $d.Status, $d.Class, $d.FriendlyName, $d.InstanceId)
        }
    } else {
        Write-Host "  (none)"
    }
    $FinalSnap = Get-ComPortSnapshot
    Show-ComSnapshot -Snapshot $FinalSnap -Label "Final COM ports:"

    # Timing-encoded telemetry beacon: wait for adb to return and decode kernel dwell time from /proc/uptime.
    Write-Host ""
    Write-Host ("=== Timing-Encoded Telemetry Beacon (waiting for adb up to {0}s total from fastboot boot start) ===" -f $AdbReturnTimeoutSecs) -ForegroundColor Cyan
    $adb_online_s = $null
    $uptime_s = $null

    while ($BootSw.Elapsed.TotalSeconds -lt $AdbReturnTimeoutSecs) {
        $AdbList = @(Get-AdbDevices)
        $AdbBack = $null
        if (-not [string]::IsNullOrWhiteSpace($TargetSerial)) {
            $AdbBack = $AdbList | Where-Object { $_.Serial -eq $TargetSerial -and $_.State -eq 'device' } | Select-Object -First 1
        } else {
            $AdbBack = $AdbList | Where-Object { $_.State -eq 'device' } | Select-Object -First 1
            if ($null -ne $AdbBack) {
                $TargetSerial = $AdbBack.Serial
            }
        }

        if ($null -ne $AdbBack) {
            $adb_online_s = $BootSw.Elapsed.TotalSeconds
            # Retry briefly in case adbd came up a moment before shell is ready.
            for ($try = 0; $try -lt 5; $try++) {
                $uptime_s = Get-AdbProcUptimeSecs -Target $TargetSerial
                if ($null -ne $uptime_s) {
                    $adb_online_s = $BootSw.Elapsed.TotalSeconds
                    break
                }
                Start-Sleep -Milliseconds 200
            }
            break
        }
        Start-Sleep -Milliseconds 250
    }

    Write-Host ("  t_fastboot_done_s        = {0}" -f (Format-Sec $t_fastboot_done_s))
    Write-Host ("  t_pid_d00d_rem_s         = {0}" -f (Format-Sec $t_pid_d00d_rem_s))
    Write-Host ("  adb_online_s             = {0}" -f (Format-Sec $adb_online_s))
    Write-Host ("  uptime_s                 = {0}" -f (Format-Sec $uptime_s))

    if ($null -ne $adb_online_s -and $null -ne $uptime_s) {
        $elapsed_to_miui_kernel_s = $adb_online_s - $uptime_s
        $estimated_kernel_dwell_s = $elapsed_to_miui_kernel_s - $AblOverheadSecs
        $bucket = Get-TelemetryBucket -DwellSecs $estimated_kernel_dwell_s

        Write-Host ("  elapsed_to_miui_kernel_s = {0}" -f (Format-Sec $elapsed_to_miui_kernel_s))
        Write-Host ("  abl_overhead_s           = {0}" -f (Format-Sec $AblOverheadSecs))
        Write-Host ("  ESTIMATED_KERNEL_DWELL_S = {0}" -f (Format-Sec $estimated_kernel_dwell_s)) -ForegroundColor Green
        Write-Host ("  DECODED_BUCKET           = {0}" -f $bucket) -ForegroundColor Green
    } else {
        Write-Host ("  ESTIMATED_KERNEL_DWELL_S = unavailable (adb did not return with /proc/uptime within {0}s)" -f $AdbReturnTimeoutSecs) -ForegroundColor Red
    }

    exit 2
}

Write-Host ""
Write-Host ("Detected new USB serial port {0} after {1:n2}s!" -f $DetectedPort, $Sw.Elapsed.TotalSeconds) -ForegroundColor Green

$OutDir = Split-Path -Parent $OutLog
if (-not [string]::IsNullOrWhiteSpace($OutDir) -and (-not (Test-Path -LiteralPath $OutDir))) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

# Step 5: Stream live output straight to stdout and log file.
Write-Host ("Starting reader: {0} {1} --port {2} --baud {3} --out-log {4} --timeout-secs {5}" -f $Python, $ReaderScript, $DetectedPort, $Baud, $OutLog, $ReadTimeoutSecs) -ForegroundColor Cyan
& $Python $ReaderScript --port $DetectedPort --baud $Baud --out-log $OutLog --timeout-secs $ReadTimeoutSecs
exit $LASTEXITCODE
