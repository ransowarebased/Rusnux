# Redmi Note 8 (`ginkgo` / SM6125) RAM-Only Boot Guide

This document describes the exact stock `boot.img` header extracted from
`..\devices\redminote8\stockfirmware\images\boot.img`,
the safe **RAM-only** `fastboot boot` workflow, the early visual/persistent
proof path (`cont_splash_region@5c000000` + `ramoops@61600000`), and ABL
position-independence caveats verified on `out/rusnux-sm6125-ginkgo.elf`.

> **Safety invariant:** Never run `fastboot flash` during bring-up.
> `tools/boards/sm6125-ginkgo/boot-ginkgo-ram.ps1` only ever invokes `fastboot boot`, which loads
> the image into DDR RAM without touching eMMC. The test phone has an
> unreliable Power button. A RAM boot can still hang until the battery drains.

## Recovery tests before Android

The previous USB log ended at `vt-pre`. A clear pending bit and the APSS
watchdog register readback did not establish that an interrupt or reset
would occur. The exact instruction where progress stopped is unknown.

Build separate RAM images and check their headers offline with PowerShell.

```powershell
foreach ($test in 'Reset', 'Heartbeat', 'Wdt', 'El0') {
    .\scripts\build.ps1 -Release -PackBootImg -RecoveryTest $test
    $image = "out/rusnux-ginkgo-$($test.ToLowerInvariant())-test.img"
    .\tools\boards\sm6125-ginkgo\boot-ginkgo-ram.ps1 -DryRun -BootImg $image
}
```

These images skip Android and real eMMC discovery. The default build without
`-Android` also skips the Android loader. Use an explicit `-BootImg` path for
each test. The validator defaults to the separate `rusnux-ginkgo-boot.img`.

| Image suffix | Expected behavior on ginkgo |
| --- | --- |
| `reset-test.img` | The primary masks interrupts, publishes its final heartbeat and waits. Expect a secondary PSCI reset after 3 s. The primary fallback at 5 s indicates failure. USB may enumerate too late, so watch the display. |
| `heartbeat-test.img` | With caches and buttons active, watch 32 s of progress. The primary then stops sending heartbeats. Expect a reset about 3 s after the last signal. A reset during the progress phase is a failure. |
| `wdt-test.img` | Programs APSS bark/bite for 2/3 seconds after button startup. A primary PSCI request after 6 seconds signals that the hardware reset was ineffective. |
| `el0-test.img` | Requires two real EL1 timer interrupts and a tiny EL0 program returning 73 through SYS_EXIT. Look for `ticks=2 verified=true` and `EL0 SYS_EXIT verified`. |

Test the secondary reset first. Verify a volume key also restarts a normal
diagnostic boot before trying Android. The software cannot infer the result
of a reset across RAM boots. Keep Android disabled if recovery is unreliable.

The supervisor checks the primary timestamp every 10 ms and requests PSCI
reset after **3 s without progress**. There is no wall-clock boot limit.
The primary publishes progress at boot milestones, after successful ELF
read chunks, after completed system calls and during bounded diagnostic
countdowns. Timer IRQs, button reads and USB polling alone cannot keep it
alive. A legitimate operation that runs for 3 s without a checkpoint can
also trigger a reset. Only add checkpoints where work actually advances.

The primary checks the supervisor timestamp before refreshing the APSS
watchdog (5 s bark, 6 s bite). The dedicated hardware test intentionally
withholds that refresh while maintaining the software heartbeat. Another
CPU samples the PMIC roughly every 25 ms. Any detected Power or volume
press requests reset. After the diagnostic workload completes, the normal
8 s USB log drain still ends with a deliberate reboot.

Rust panics, fatal EL1 faults, SError and unexpected FIQ request reset
immediately. A short panic message goes to ramoops when mapped and available
without waiting. Ordinary EL0 process faults can still unwind to the kernel.
Before a valid PSCI conduit is known there may be no way to reset. Loss of
the counter, a whole-SoC freeze or unresponsive firmware can defeat software
recovery. APSS bite remains unconfirmed on this phone.

With `-Android`, the kernel requires live recovery workers and the same
EL1/EL0 checks every boot before invoking the Android loader. The GICv3
QEMU test additionally preempts an infinite EL0 loop. The SMP regression
checks the QMP shutdown reason after a stall, a missing secondary, a kernel
panic while holding the runtime lock and a synchronous EL1 fault. Run the
extended regression with `python tools/testing/test-recovery.py <qemu-exe> out/rusnux.Image --long`.
QEMU cannot validate the Qualcomm PMIC, APSS bite or firmware reset.

---

## 1. Stock `boot.img` Header vs Recommended `mkbootimg.py` Parameters

Unpacked with `..\devices\redminote8\tools\unpack_bootimg.py`
into `re-work/stock_boot_unpack/` (gitignored).

| Field | Stock `boot.img` (`V12.5.2.0.RCOMIXM`) | Recommended `mkbootimg.py` Flag |
|---|---|---|
| Boot magic | `ANDROID!` | *(automatic)* |
| `header_version` | `2` | `--header_version 2` |
| `header_size` | `1660` | *(automatic for v2)* |
| `page_size` | `4096` | `--pagesize 4096` |
| `kernel_size` | `15,014,973` bytes (gzip of `35,795,456`-byte `Image`, `text_offset=0x80000`, `image_size=0x2525000`, `flags=0xa`, `ARM\x64` magic) | `--kernel out/rusnux-sm6125-ginkgo.Image` (uncompressed or `.gz`) |
| `kernel_load_address` | `0x00008000` (`base=0x00000000` + `kernel_offset=0x00008000`) | `--base 0x00000000 --kernel_offset 0x00008000` |
| `ramdisk_size` | `0` | *(omit)* |
| `ramdisk_load_address` | `0x00000000` *(differs from current `tools/build.ps1` `0x01000000`)* | `--ramdisk_offset 0x00000000` |
| `second_size` | `0` | *(omit)* |
| `second_load_address` | `0x00000000` | `--second_offset 0x00000000` |
| `tags_load_address` | `0x00000100` | `--tags_offset 0x00000100` |
| `dtb_size` | `1,172,101` bytes (concatenated FDTs; device selects `ro.boot.dtb_idx=8`, `ro.boot.dtbo_idx=14`) | `--dtb ..\devices\redminote8\work\stock_boot\dtb` |
| `dtb_load_address` | `0x0000000001f00000` | `--dtb_offset 0x01f00000` |
| `os_version` | `11.0.0` | `--os_version 11.0.0` |
| `os_patch_level` | `2022-02` | `--os_patch_level 2022-02` |
| `product_name` | `""` (empty) | *(omit)* |
| `recovery_dtbo_size` | `0` | *(omit)* |
| `cmdline` | `console=ttyMSM0,115200n8 androidboot.hardware=qcom androidboot.console=ttyMSM0 androidboot.memcg=1 lpm_levels.sleep_disabled=1 video=vfb:640x400,bpp=32,memsize=3072000 msm_rtb.filter=0x237 service_locator.enable=1 swiotlb=1 earlycon=msm_geni_serial,0x4a90000 loop.max_part=7 cgroup.memory=nokmem,nosocket buildvariant=user` | `--cmdline "console=ttyMSM0,115200n8 earlycon=msm_geni_serial,0x4a90000 androidboot.hardware=qcom androidboot.console=ttyMSM0"` |

Live device read-only ADB check (`DEVICE_SERIAL`):
- `ro.boot.dtb_idx` = `8`
- `ro.boot.dtbo_idx` = `14`
- `ro.boot.console` = `ttyMSM0`
- `ro.boot.flash.locked` = `0` (unlocked)
- `ro.boot.secureboot` = `1` (hardware eFuse secure boot active; EL2 owned by `hyp`)
- `ro.boot.verifiedbootstate` = `orange`
- `ro.boot.hardware` = `qcom`
- `/proc/cmdline` and `/sys/fs/pstore`: denied to unprivileged `shell`

### Note on `tools/build.ps1` differences
Current `tools/build.ps1` uses:
- `--ramdisk_offset 0x01000000` (stock is `0x00000000`; harmless when `ramdisk_size=0`, but matching stock `0x00000000` is cleaner).
- Missing `--os_version 11.0.0 --os_patch_level 2022-02` (recommended to match stock v2 header).
- Missing `--second_offset 0x00000000` (default in `mkbootimg.py` is `0x00f00000`).
- Uses `earlycon=qcom_geni,0x04a90000` (stock uses `earlycon=msm_geni_serial,0x4a90000`; irrelevant to `rusnux` itself, which reads hardware directly, but good to align).
- Stock `boot.img` stores a **gzip-compressed** `Image` (`15,014,973` bytes -> `35,795,456` bytes). Qualcomm ABL accepts both uncompressed `Image` and gzipped `Image.gz` when `ARM\x64` magic is valid.

---

## 2. Position-Independence & ABL Load-Address Verification

Verified on `out/rusnux-sm6125-ginkgo.elf` with `llvm-objdump` and `llvm-readelf`:

- **Entry header (`_head` at `0x80080000`)**:
  - `b _start` (`0x80081000`)
  - `text_offset = 0x80000`, `image_size = 0x140000`, `flags = 0x0a` (LE, 4K pages, place anywhere at 2 MiB-aligned base), `magic = ARM\x64` (`0x644d5241`)
- **`_start` (`0x80081000`)**: **100% PC-relative** (`adr` / `adrp`+`add :lo12:` for `__stack_top`, `__bss_start`, `__bss_end`, and `exception_vectors`).
- **`exception_vectors` (`0x80081800`)**: **100% PC-relative** (2 KiB aligned, relative branches into common trampoline).
- **ELF relocations**: `0` dynamic relocations (`ET_EXEC`).

### **Critical ABL Caveat — Baked `.rodata` Pointers**
Because the kernel is linked as static `ET_EXEC` at `0x80080000` (without `-C relocation-model=pic` or an early MMU identity/offset map), the `.rodata` section contains **~771 baked absolute `0x8009xxxx` pointers** (static `&'static str` tables such as `RESERVED_MEMORY`, `SM6125_CLOCKS`, `miui_contracts`, and panic location structs).

- Static DTB #8 leaves `/memory reg` all zeros because ABL populates DDR base/size dynamically at boot.
- On SM6125, `hyp_region` is `0x45700000`, `cont_splash_region` is `0x5c000000`, and `ramoops` is `0x61600000`.
- If ABL places our `ARM64 Image` at any 2 MiB-aligned physical address **other than `0x80080000`** (for example `0x40080000`, `0x80008000`, or another UEFI pool address), then:
  - `_head`, `_start`, `exception_vectors`, and direct PC-relative code (including the `cont_splash_region` visual banner pixels and `ramoops` `BOOT_MARKER`) still execute properly!
  - However, dereferencing any baked `0x8009xxxx` `.rodata` pointer (such as `RESERVED_MEMORY[i].name` or `log_info!` format descriptors) will read wrong memory or trigger a Data Abort until either:
    1. The kernel is built as PIE (`-C relocation-model=pic`) with a tiny `R_AARCH64_RELATIVE` self-relocator in `_start`, **or**
    2. An early EL1 MMU trampoline maps link-time VA `0x80080000` -> runtime PA before entering Rust code that dereferences static slices.

---

## 3. Early Visual Proof & Persistent Log Path

Implemented in `arch/arm64/boards/sm6125-ginkgo/lib.rs`:

1. **Stage 1 — `cont_splash_region@5c000000` visual banner (runs FIRST, zero UART dependency)**:
   - Region: `0x5C00_0000..0x5CF0_0000` (15 MiB, `no_map: false` in DTB #8).
   - Framebuffer footprint: `1080 × 2340 × 4 = 10,108,800` bytes (`0x009A_3F00` < 15 MiB), never touches `dfps_data_region@5cf00000`.
   - Clears screen to dark slate (`#0F172A`), draws **GREEN** top bar (`y = 0..28`), large centered text:
     - `RUSNUX SM6125/GINKGO EL1` (`scale = 4`, white)
     - `RAM-ONLY BOOT | EMMC UNTOUCHED` (`scale = 3`, green)
     - `FB 0x5C000000  RAMOOPS 0x61600000` (`scale = 2`, amber)
   - Flushes modified lines to DRAM PoC with `rusnux_arch_aarch64::sysregs::clean_dcache_range` (`dc cvac` + `dsb sy`) so the MDP/DSI DMA scanout engine immediately sees the new pixels.
   - Note: even if ABL configures `RGB888` (3 bpp) or `BGR` instead of `XRGB8888`, full-width colored bars and high-contrast text remain unmistakably visible on screen.

2. **Stage 2 — `ramoops@61600000` persistent marker**:
   - Region: `0x6160_0000..0x61A0_0000` (4 MiB, `no_map: false` in DTB #8).
   - Initializes `"DBGC"` (`0x43474244`) circular buffer header and appends `"\n=== RUSNUX_BOOT_MARKER SM6125/GINKGO EL1 ===\n"`.
   - Cleans D-cache lines for both the header (`0x6160_0000`) and the newly written ring slice so logs survive a warm reboot.
   - Draws **CYAN** second status bar (`y = 28..56`) and cleans D-cache.

3. **Stage 3 — Timeout-guarded `GENI_UART` (`0x04A9_0000`)**:
   - Draws **AMBER** third status bar (`y = 56..84`) **before** touching UART MMIO. If gated clocks cause an SError on hardware, the Amber bar visually confirms Stages 1 and 2 completed.
   - Reads `fw_revision()`; if `0xFFFF_FFFF`, skips UART cleanly and paints a **RED** indicator on the right end of the Amber bar.
   - Otherwise calls `uart.init()`, paints a **GREEN** indicator on the right end of the Amber bar, and sends burst TX with automatic disable on the first timeout (`ConsoleError::Timeout`) so a dead serial bus can never stall boot logs.

4. **Future MMU mapping requirements**:
   - `cont_splash_region@5c000000`: map Normal Non-Cacheable (or Normal WB with explicit `clean_dcache_range`).
   - `ramoops@61600000`: map Normal Non-Cacheable (or Normal WB with explicit `clean_dcache_range` before reset).

---

## 4. RAM-Only Boot Procedure (`fastboot boot`)

1. **Build and validate (dry-run by default)**:
   ```powershell
   .\tools\build.ps1 -Board sm6125-ginkgo -PackBootImg
   .\tools\boards\sm6125-ginkgo\boot-ginkgo-ram.ps1
   ```
   Dry-run validates `ANDROID!` magic, header version, page size, DTB size, and embedded `ARM\x64` magic (supports both uncompressed `Image` and gzipped `Image.gz`).

2. **Reboot phone to fastboot mode (manually, when ready)**:
   ```powershell
   adb -s DEVICE_SERIAL reboot bootloader
   ```

3. **Execute temporary RAM-only boot**:
   ```powershell
   .\tools\boards\sm6125-ginkgo\boot-ginkgo-ram.ps1 -Execute
   ```

4. **What to look for on the LCD**:
   - Dark slate background replacing the Redmi/Mi logo.
   - **GREEN** bar (row 0..28): EL1 entered & framebuffer writable.
   - **CYAN** bar (row 28..56): `ramoops` `"DBGC"` ring + `RUSNUX_BOOT_MARKER` flushed.
   - **AMBER** bar (row 56..84): about to probe `GENI_UART@0x04a90000` (right-edge **GREEN** = probed, **RED** = skipped).
   - Large text: `RUSNUX SM6125/GINKGO EL1`.
   - Boot logs wrapping in place below `y = 320` (plus `GENI_UART` if attached).

5. **Rollback / Recovery**:
   - Once button monitoring starts, press either volume key or Power. Check the recovery limits above if the phone stays frozen.
   - After booting into recovery/rooted shell/pstore-capable kernel, inspect `ramoops@61600000` for `"DBGC"` (`0x43474244`) and `RUSNUX_BOOT_MARKER`.


---

## Verified Real-Hardware Boot Result (2026-12-26)

- **Device**: Redmi Note 8 (`ginkgo` / `SM6125` / `trinket`, `DEVICE_SERIAL`, unlocked bootloader, `ro.boot.secureboot=1`).
- **Command**: `fastboot boot out/rusnux-ginkgo-boot.img` (RAM-only, `1224 KB`, `OKAY [0.194s]`).
- **Build**: Commit `0877868` (AArch64 PIE, link base `0x0`, 416 `R_AARCH64_RELATIVE` relocations).
- **Observed on 1080x2340 LCD**:
  - `cont_splash_region@5c000000` banner + scrolling `FbConsole` rendered cleanly.
  - **`[SELFTEST] ALL PASSED (9/9)`**.
  - Entered `entering low-power WFI loop` (before auto-reset was added in `a879de8`).
- **Next build (`a879de8`+)**: mandatory **auto-reset** (`PSCI SYSTEM_RESET` + `PS_HOLD @ 0x0440_B000 = 0` fallback) and reset-on-panic/exception so a broken Power button is never stuck again, plus `drivers/usb` (`snps,dwc3` CDC-ACM console; the host `"LKDB"` debug framing spec was subsequently removed from the kernel and archived in `Rusnux OS`).

## Verified Live USB CDC-ACM (`COM3`) Serial Console Result (2026-12-28)

- **Host enumeration**: `USB\VID_1D6B&PID_0104\GINKGO-001` bound natively to Windows `usbser.sys` as **`COM3`** in **`4.76s`** (zero Zadig, zero custom INF).
- **Captured output**: `4,107` bytes live via `tools/boards/sm6125-ginkgo/capture-ginkgo-usb.ps1 -Execute` (RAM-only `fastboot boot`, eMMC untouched).
- **Root-cause fixes verified against `work/stock_boot/Image` (`qusb_phy_init @ 0x8cc0a8..0x8cc67c`, `dwc3_msm`, `gcc_trinket`)**:
  1. `usb30_prim_gdsc` (`GCC + 0x1A004`): clear `SW_COLLAPSE` (bit 0) and poll `PWR_ON` (bit 31).
  2. `QUSB2 v1` (`0x0161_3000`): `tcsr_clamp_dig_n_1p8 (0x003C_B250) &= !1`, pulse `gcc_qusb2phy_prim_bcr (GCC + 0x1C000)` bit 0, `+0xB4 = 0x23`, `+0xC4 = 0`, 11 DTB #8 tuning pairs, `+0xB4 = 0x22`, `"cmos"` `+0x04 |= 0x80`, poll `+0x38` bit 5.
  3. `QSCRATCH` (`0x04EF_8800`): `RAM1 (0xF8828) |= 0x18`, `GENERAL_CFG (0xF8808)` UTMI clk mux (`|= 0x06 | 0x100` → `|= 0x009` → `&= !0x100`), removed unverified `SW_SESSVLD_SEL` (bit 28).
  4. `DWC3` (`0x04E0_0000`): execute `DCTL_CSFTRST` (`reuse_bootloader_phy = false`), clear `PHYIF` + set `USBTRDTIM = 9` (8-bit 60 MHz UTMI), preserve armed `EP0_OUT` `SETUP` on `DeviceReset`.
- **Key live hardware readings**:
  - `[ginkgo] DWC3 CDC-ACM ready gdsc=1 phy=1 stg=5 hlt_to=0 err=None`
  - `[ginkgo] DWC3 ID=0x5533330a GCTL=0x00112001 DSTS=0x00820001 DCTL=0x90f00000`
  - `[ginkgo] QSCRATCH GCFG=0x0000000f HSPHY=0x00100000`
  - `entry_el=EL1 mpidr=0x80000000 midr=0x51af8014 (impl=0x51 part=0x801) dtb=0x454fe000`
  - `CNTFRQ_EL0=19200000 Hz`, `psci: conduit=Smc version=1.0`, `ram=4061 MiB reserved=675200 KiB`
  - `image=0x40080000..0x40230000 (1728 KiB)` (PIE self-relocated cleanly)
  - `[SELFTEST] ALL PASSED (10/10)`
  - `drv-test: gpio_keys=true vibrator=true ashmem=true backlight=true rtc=true ext4=true`
  - `drv-test-r4: touch=true binder=true power_supply=true seccomp=true verity=true sensors=true usb=true` *(that 2026-12-28 capture also included a placeholder audio module-loader stub check since removed from the kernel; userspace/host reference docs live in `Rusnux OS`)*

## Verified Phase-1 Live Silicon Result: 8/8 SMP + Real eMMC + MIUI `ext4`/`f2fs` (2026-12-28)

- Captured live over **`COM3`** (`6,866` bytes, RAM-only `fastboot boot`, eMMC strictly read-only, `last_err=0`, `blocks_read=380`):
  - **SMP**: `smp: attempted=7 online=8/8 mask=0xff errs=0` (4x LITTLE + 4x BIG Kryo 260 via `PSCI CPU_ON`, 100% PIE PC-relative trampoline, `LDAR`/`STLR` when `SCTLR_EL1.C == 0`).
  - **eMMC (`4744000.sdhci`, `sdhc_1` v5)**: `ver=0x7202 caps0=0x742dc8b2` (`base_clk=200 MHz`, `v1_8=1` only -> `PWR=0x0B`), `total_blocks=122142720 (59640 MiB)`, `clk=0x0407` (~25 MHz), `CMD0→CMD1→CMD2→CMD3→CMD7→CMD8(EXT_CSD)→CMD17` PIO, writes/erases strictly rejected (`CMD24/25/26/27/35/36/38/42/43`).
  - **GPT**: `crc_ok=true total=88 live=87 stored=87` (`metadata`, `persist`, `boot`, `vendor`, `system`, `userdata`).
  - **MIUI `system` (`ext4`, LBA `10059776`, 4608 MiB)**: `bs=4096 inodes=290304 blocks=1161015 entries=46 init=true build_prop=true`.
  - **MIUI `vendor` (`ext4`, LBA `6914048`, 1536 MiB)**: `bs=4096 inodes=96768 blocks=386991 entries=22 init=false build_prop=true`.
  - **MIUI `metadata` (`ext4`, LBA `200704`, 16 MiB)**: `bs=4096 inodes=4096 blocks=4096 entries=10` (`vold`).
  - **MIUI `userdata` (LBA `19496960`, 50119 MiB)**: `f2fs_magic=0xf2f52010 match=true`.
  - **Phase-1 selftests**: `selinux=true sdhci=true gpt_view=true smp_layout=true android_rt=true`.

## Verified Phase-2 Live Silicon Result: SELinux, Dynamic ELF Inspection, SPMI v5, SCM/QSEECOM (2026-12-28)

- Captured live over **`COM3`** (`7,280` bytes, RAM-only `fastboot boot`, eMMC/PMIC/TZ strictly read-only, `blocks_read=1036`, `last_err=0`, zero panics/SErrors):
  - **Real `precompiled_sepolicy` (`vendor` ext4)**: `/etc/selinux/precompiled_sepolicy` (`892,712` B, `ver=30`, `mls=true`, `unk=deny`, `sym=8`, `ocon=7`, `ext=true`, `load=ok gen=1`).
  - **Real `/system/bin/init` (`system` ext4)**: `1,054,024` B, `ET_DYN` (`type=3`), `entry=0x2f000`, `ph=12`, `load=4`, `PT_INTERP=/system/bin/bootstrap/linker64`.
  - **Real `/system/bin/bootstrap/linker64` (`system` ext4)**: `1,441,536` B, `ET_DYN` (`type=3`), `entry=0x4cc60`, `ph=10`, `load=4`, `interp=none`.
  - **Early heap headroom**: `total=1024 KiB used=17 KiB free=1006 KiB` (confirms EL0 `init` + `linker64` execution must back segments from `PMM`).
  - **SPMI PMIC Arb v5 (`1c40000.spmi`)**: `ver=0x50010000` (`maj=5`), `scan=512`, `valid=187`, `ee=71`, `irq=175`.
    - `s0` (PM6125): `apid=7`, `dig=0.0`, `ana=1.1`, `type=0x51/0x2d`.
    - `s2` (PMI632): `apid=88`, `dig=0.0`, `ana=2.0`, `type=0x51/0x25`.
  - **SCM / PAS (EL3 TrustZone, read-only)**: `info=1 pas=1 init=1 mem=1 auth=1 shut=1 n=6 sup=0 mask=0x0 err=0 last=None` (note: `pas_is_supported` arg/return convention to double-check in Phase 3).
  - **QSEECOM (`0x5e400000`, `20 MiB`)**: `a4k=1 a1m=1 no_map=1 mem=0` (metadata-only; respects DTB #8 `no-map`).
  - **Phase-2 selftests**: `selinux_phase2=true elf_dynamic=true spmi=true qseecom_scm=true runtime_phase2=true`, `[SELFTEST] ALL PASSED (10/10)`.

## Verified Phase-3 + 3.1 Live Silicon Result: Anti-Hang Safety Net, Real MMU & First EL0 Entry (2026-12-28)

- Captured live over **`COM3`** (`5,903` bytes, RAM-only `fastboot boot`, eMMC/PMIC/TZ strictly read-only, zero `Errno 31`, zero hangs):
  - **Real PM6125 hardware button discovery (`DTB #8` + `DTBO #14` + `core + 0x0900`)**: `btn: pon_apid=Some(1) vol_up_apid=Some(124)` (`volume_up` = SPMI GPIO5 `ppid=0x00C4` reg `0x10` active-low; `volume_down`/`power` = PON `ppid=0x0008` `PON_INT_RT_STS` `0x10` bits `1`/`0`).
  - **SCM SMC64 probe**: `s64=Ok(true) info=1 pas=1 sup=0 mask=0x0 err=0 r0=0 r1=0x0 r2=0x0` (standard yielding `0x4200_xxxx` confirmed working; `PAS_IS_SUPPORTED` still reports `r1=0` on SM6125 TZ for these IDs — investigate next if needed).
  - **Chunked PMM ELF load**: `heap: used=5K free=1018K init=1054024B interp=1441536B` (`16 KiB` chunks with `poll_usb_console()` + `read_buttons()` completely eliminated `SetCommState` `Errno 31`).
  - **EL1 MMU enabled safely on real Kryo 260**: `mmu: ON ttbr0=0x404e2000 wb2m=516 nc2m=10 sctlr=0xc0180d` (`0x0..0x4000_0000` Device-nGnRnE, DDR 2 MiB NormalWb skipping `no-map`, `cont_splash`/`ramoops` NormalNc, user VA at `0x0010_0000_0000..0x0010_8000_0000`).
  - **First live EL0 entry + GICv3 PPI 27 watchdog proof**:
    - `el0-init: enter /system/bin/bootstrap/linker64 e=0x102004cc60 exe_e=0x100002f000 sp=0x107fffee70 pgs=516`
    - `el0-init: exit rc=-3 why=timer_timeout sc=0 unh=0 f_unh=None h=0 t=0` (preempted cleanly at `+10.34s` via `SPSR_EL0T_IRQ_UNMASKED = 0x340`, EOI-before-unwind, clean return to EL1 and `AUTO-RESET` countdown).
  - **Phase-3 selftests**: `phase3-test: ext4_phase3=true runtime_phase3=true`, `[SELFTEST] ALL PASSED (10/10)`.
  - **Next (Phase 4)**: save & log `frame.elr`/`far`/`sp_el0`/`x0..x7` on `timer_timeout` inside `traps::on_irq` to pinpoint why `linker64` spun before its first `svc #0`.
