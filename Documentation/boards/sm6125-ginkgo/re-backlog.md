# Redmi Note 8 (`ginkgo` / SM6125) — Reverse Engineering Backlog

> Clean-room driver & ABI specification backlog for `rusnux` (`no_std` Rust).
> Ground truth inputs:
> - **Device Tree**: `..\devices\redminote8\work\stock_boot\dtb` (DTB index `8`) + `stockfirmware\images\dtbo.img` (DTBO index `14`) — parsed into [`ginkgo-dt-map.md`](./ginkgo-dt-map.md) and [`tools/re/ginkgo_dt_map.json`](../../../tools/re/ginkgo_dt_map.json).
> - **Stock Kernel `Image`**: `..\devices\redminote8\work\stock_boot\Image` (`35,795,456` B, Linux `4.14.190-perf`, `CONFIG_KALLSYMS=y`, `CONFIG_KALLSYMS_ALL=y`, `CONFIG_KALLSYMS_BASE_RELATIVE=y`).
> - **Firmware Blobs**: `..\devices\redminote8\stockfirmware\images\` (`abl.elf`, `hyp.mbn`, `tz.mbn`, `devcfg.mbn`, `xbl.elf`, `xbl_config.elf`, `vbmeta.img`).
> - **Kernel Config**: `..\devices\redminote8\dumps\stock.config` (`35,368` B gzipped source).
> - **Disassembler**: IDA Professional 9.5 (`D:\Programacao\RE Tools\IDA Professional 9.5\idat.exe` / `ida.exe`) with [`tools/re/ida_extract_drivers.py`](../../../tools/re/ida_extract_drivers.py).

> **Strict rule:** Zero Linux C source or headers are linked/vendored. RE findings inform clean-room Rust `no_std` register maps, protocol state machines, and MIUI/Android ABI ioctl contracts.

---

## 1. RE Methodology & Workflow

1. **Hardware base addresses & IRQs (`stock_boot/dtb` + `dtbo.img`)**
   - Always extract MMIO bases, sizes, GICv3 SPI/PPI numbers, reserved-memory ranges, and compatible strings via `tools/re/parse_dtb.py`.
   - Cross-check board-specific overrides (display panel, touchscreen, fingerprint, audio codec, charger) in DTBO index `14` (`qcom,trinket-idp`).
2. **Feature & ABI surface (`dumps/stock.config`)**
   - Verify enabled kernel options (e.g., `CONFIG_ARM64_VA_BITS=39`, `CONFIG_QCOM_SCM=y`, `CONFIG_QSEECOM=y`, `CONFIG_ARM_SMMU=y`, `CONFIG_PSTORE_RAM=y`, `CONFIG_F2FS_FS_ENCRYPTION=y`, `CONFIG_ANDROID_BINDERFS=y`, `CONFIG_ASHMEM=y`, `CONFIG_ION=y`, `CONFIG_MSM_KGSL=y`).
3. **Register offsets, ioctl structs & state machines (IDA Professional 9.5)**
   - Run `ida_extract_drivers.py` headlessly against `stock_boot/Image` to gather string EAs, XREFs, and enclosing functions for each driver.
   - Reconstruct `kallsyms` (`CONFIG_KALLSYMS_BASE_RELATIVE=y`) before deep decompilation with Hex-Rays.
   - For EL2/EL3 interfaces (PSCI, SCM call IDs, hyp secure-buffer calls), inspect `hyp.mbn` and `tz.mbn` read-only in IDA 9.5 solely to document the exact SMC/HVC calling convention used by EL1.
   - For vendor modules (`wlan.ko`, `*_dlkm.ko` from `/vendor/lib/modules/`), run `ida_extract_drivers.py` per `.ko` once pulled from the vendor image.
4. **Validation**
   - Document verified offsets in `Documentation/boards/sm6125-ginkgo/ginkgo-dt-map.md` / driver crate docs. Mark any unverified offset with `TODO(re)`.

---

## 2. Priority Core Subsystems (Built-in in `stock_boot/Image`)

| Priority | Subsystem / Driver | DT / Hardware Anchor | Status | RE Targets (IDA 9.5 + `stock.config`) |
|---|---|---|---|---|
| **P0** | **GICv3 & Arch Timer** | `GICD 0x0f200000`, `GICR 0x0f300000`, timer `19.2 MHz` | DT Verified | Confirm redistributor stride/power-up sequence on Kryo 260 |
| **P0** | **GENI SE Console (`ttyMSM0`)** | `0x04a90000` (`qcom,msm-geni-console`, SPI 331) | DT Verified | Verify GENI TX FIFO registers (`SE_GENI_TX_FIFOn`), status bits, clock/vote assumptions left on by ABL |
| **P0** | **PSCI & SMCCC / SCM** | `arm,psci-1.0` (`smc`), `qcom,scm` | DT Verified | Extract SM6125 SCM SIP service/command IDs (cold boot, PIL auth, SMMU secure init, `tz-log`) |
| **P0** | **Ramoops / pstore & Restart** | `ramoops@61600000` (`0x400000`), `pshold@440b000`, `imem@c125000` | DT Verified | Confirm ramoops record layout/ECC, `restart_reason@c12565c` magic values |
| **P1** | **SDHCI eMMC (`4744000.sdhci`)** | `0x04744000` (CMDQ `0x04745000`, ICE `0x04748000`, SPI 348/352) | DT Verified | Verify `qcom,sdhci-msm-v5` DLL/vendor registers, HS400 tuning, ICE inline-crypto key slots |
| **P1** | **Clocks / TLMM / SPMI PMIC** | `gcc@1400000`, `dispcc@5f00000`, `gpupcc@5990000`, `pinctrl@400000`, `spmi@1c40000` | DT Verified | Extract PMIC Arbiter v5 channel mapping for `pm6125` (sid 0/1) & `pmi632` (sid 2/3) |
| **P1** | **Binder / Ashmem / ION** | `/dev/binderfs/*`, `/dev/ashmem`, `/dev/ion` | ABI Backlog | Exact ioctl numbers/structs for Android 11 (`SDK 30`) `binder_ioctl`, `ashmem`, `ion` heaps |
| **P2** | **Display (SDE / DSI / cont_splash)** | `mdss_mdp@5e00000`, `dsi_ctrl0@5e94000`, `cont_splash@5c000000` (`0xf00000`) | DT Verified | Splash framebuffer geometry/stride left by ABL; SDE CTL/SSPP/LM/INTF register deltas |
| **P2** | **SMMU (`qsmmu-v500`)** | `apps-smmu@0xc600000`, `kgsl-smmu@0x59a0000` + TBUs | DT Verified | Stream-to-context mappings, secure-buffer SCM handoff (`CONFIG_QCOM_SECURE_BUFFER=y`) |
| **P2** | **TrustZone: QSEECOM / SMCInvoke / QCE** | `46d00000.qseecom`, `46d00000.smcinvoke`, `qcedev@1b20000`, `tz-log@c125720` | DT Verified | Exact `/dev/qseecom`, `/dev/smcinvoke`, `/dev/qce` ioctl structs & shared-buffer framing |
| **P2** | **GPU: Adreno 610 (KGSL)** | `kgsl-3d0@5900000` (SPI 177), `gpu_region@57515000` | DT Verified | KGSL 3D0 ioctls (`/dev/kgsl-3d0`), ringbuffer/CP submit, A610 zap shader PIL load |
| **P3** | **USB (`dwc3`) & EUD** | `ssusb@4e00000` / `dwc3@4e00000`, `qusb@1613000`, `eud@1610000` | DT Verified | Fastboot/ADB gadget endpoint bringup, QUSB2 PHY tuning sequence |
| **P3** | **IPA / GSI & Modem PIL** | `ipa@5800000`, `mss@6080000`, `smem@46000000`, `modem_region@4b000000` | DT Verified | SMEM v11 table layout, RPM GLINK (`SPI 194`), PIL TZ auth/shutdown sequence |
| **P3** | **Touchscreen / Fingerprint** | DTBO #14: `focaltech,fts` / `novatek,NVT-ts-spi`, `goodix_fp` / `fpc1020` | DTBO Verified | Determine active panel/TP vendor on target unit; SPI GENI protocol & firmware download |

---

## 3. Stock `/dev/*` Nodes (MIUI Userspace Contract)

All critical character device nodes observed on stock `ginkgo` (`devices/redminote8/docs/kernel-and-mitigations.md`):

| Node | Permissions / Owner | Backing Subsystem | RE / Clean-Room Status |
|---|---|---|---|
| `/dev/qseecom` | `crw-rw---- system:drmrpc` | `qseecom@46d00000` (`CONFIG_QSEECOM=y`) | Backlog (P2) — required by Keymaster/Gatekeeper/FBE |
| `/dev/smcinvoke` | `crw-rw---- system:drmrpc` | `smcinvoke@46d00000` | Backlog (P2) — object-capability TZ bridge |
| `/dev/qce` | `crw-rw---- system:drmrpc` | `qcedev@1b20000` (`CONFIG_QTI_CRYPTO_TZ=y`) | Backlog (P2) — Qualcomm crypto engine |
| `/dev/diag` | `crw-rw---- system:vendor_qti_diag` | Qualcomm Diag char driver | Backlog (P4) — stub/compat node |
| `/dev/adsprpc-smd` | `crw-rw-r-- system:system` | FastRPC ADSP/CDSP (`lpass`/`turing`) | Backlog (P3) — audio/compute RPC |
| `/dev/adsprpc-smd-secure` | `crw-r--r-- system:system` | Secure FastRPC | Backlog (P3) — DRM/secure compute RPC |
| `/dev/ion` | `crw-rw-r-- system:system` | Android ION allocator | Backlog (P1) — heap IDs + dma-buf export |
| `/dev/kgsl-3d0` | `crw-rw-rw- system:system` | Adreno 610 KGSL (`5900000.kgsl-3d0`) | Backlog (P2) — SurfaceFlinger/HWUI/Vulkan |
| `/dev/ashmem` | `crw-rw-rw- root:root` | Android shared memory | Backlog (P1) — memfd-backed compat |
| `/dev/binder` | symlink → `/dev/binderfs/binder` | Android Binder IPC | Backlog (P1) — core framework IPC |
| `/dev/hwbinder` | symlink → `/dev/binderfs/hwbinder` | Treble HwBinder IPC | Backlog (P1) — HAL IPC |
| `/dev/vndbinder` | symlink → `/dev/binderfs/vndbinder` | Vendor Binder IPC | Backlog (P1) — vendor-to-vendor IPC |
| `/dev/kvm`, `/dev/mem`, `/dev/kmem`, `/dev/hyp*`, `/dev/tz*` | *absent* | Intentionally omitted on stock | N/A (match stock security boundary) |

---

## 4. Complete Catalog of 36 Loaded Kernel Modules (`/proc/modules`)

Stock `ginkgo` loads 36 modules (all with addresses masked to `0x0000000000000000` for `shell`; module signature forced with `CONFIG_MODULE_SIG_SHA512=y`).

### 4.1 Connectivity, Filesystem & Wireless (3 modules)

| # | Module | Observed Size / Flag | Subsystem | RE Strategy (IDA 9.5) |
|---:|---|---:|---|---|
| 1 | `wlan` | `7,335,936` B (`O`) | `qca_cld3` / WCN3990 (`icnss@c800000`, `wlan_msa_region@53300000`) | Pull `wlan.ko` from `/vendor/lib/modules/`; extract CE rings, HTT/WMI IPC, QMI handshake, cfg80211/nl80211 surface |
| 2 | `exfat` | `143,360` B (`O`) | exFAT filesystem (SD card) | Optional P4; clean-room exFAT spec implementation |
| 3 | `msm_11ad_proxy` | `28,672` B | 802.11ad proxy | Low priority stub (no 11ad hardware active on ginkgo) |

### 4.2 Qualcomm Audio / DSP / SoundWire Stack (`*_dlkm`, 33 modules)

All marked out-of-tree (`O`). Anchor hardware: `lpass@ab00000`, `pil_adsp_region@55300000`, `bolero-cdc`, DTBO #14 `wcd937x-codec` / `tx-macro@0a460000` / `rx-macro@0a440000` / `max98927@3a`.

| # | Module | Role | RE Priority / Notes |
|---:|---|---|---|
| 4 | `wglink_dlkm` | GLINK transport wrapper for audio/DSP | P3 — inspect channel names & packet framing |
| 5 | `q6_pdr_dlkm` | Protection Domain Restart (ADSP recovery) | P3 — QMI PDR service contract |
| 6 | `q6_notifier_dlkm` | ADSP subsystem restart notifier | P3 — SSR event hooks |
| 7 | `snd_event_dlkm` | Audio subsystem event bus | P3 — master/slave enable sequencing |
| 8 | `apr_dlkm` | Asynchronous Packet Router (AP ↔ ADSP) | P3 — core Q6 packet header format (`qcom,msm-audio-apr`) |
| 9 | `adsp_loader_dlkm` | ADSP PIL firmware loader trigger | P3 — triggers `lpass@ab00000` boot via sysfs |
| 10 | `q6_dlkm` | Q6 ADSP AFE/ADM/ASM/voice/calibration core | P3 — core PCM/mixer command IDs |
| 11 | `platform_dlkm` | ASoC platform DMA/routing (`msm-pcm-*`) | P3 — FE/BE DAI link glue |
| 12 | `native_dlkm` | Native DSD / playback helper | P4 |
| 13 | `usf_dlkm` | Ultrasound framework | P4 (stub unless MIUI proximity needs it) |
| 14 | `pinctrl_wcd_dlkm` | WCD codec GPIO pinctrl | P3 — reset/IRQ pin control |
| 15 | `swr_dlkm` | SoundWire bus core | P3 — SoundWire frame/enumeration |
| 16 | `swr_ctrl_dlkm` | Qualcomm SoundWire master controller | P3 — register map under Bolero TX/RX macros |
| 17 | `hdmi_dlkm` | HDMI/DP audio codec glue | P4 (unused on ginkgo) |
| 18 | `wcd_spi_dlkm` | WCD SPI interface | P4 (check if used alongside SoundWire) |
| 19 | `stub_dlkm` | Dummy ASoC codec stub | P3 — trivial |
| 20 | `wcd_core_dlkm` | Shared WCD codec core / MBHC / regmap helpers | P3 |
| 21 | `wsa881x_dlkm` | WSA881x smart speaker amplifier | P4 (verify whether ginkgo uses WSA881x vs MAX98937/98927) |
| 22 | `bolero_cdc_dlkm` | Bolero LPASS digital codec core | P3 — core audio macro muxing |
| 23 | `wsa_macro_dlkm` | Bolero WSA macro | P3 |
| 24 | `va_macro_dlkm` | Bolero Voice Activation (VA) macro | P3 |
| 25 | `rx_macro_dlkm` | Bolero RX macro (`0x0a440000`) | P3 — DTBO #14 verified base |
| 26 | `tx_macro_dlkm` | Bolero TX macro (`0x0a460000`) | P3 — DTBO #14 verified base |
| 27 | `wcd_cpe_dlkm` | Codec Processing Engine (CPE) | P4 |
| 28 | `wcd9xxx_dlkm` | Legacy WCD9xxx common helpers | P4 |
| 29 | `mbhc_dlkm` | Multi-Button Headset Control (3.5mm jack) | P3 — jack detect/impedance |
| 30 | `wcd9335_dlkm` | WCD9335 codec driver | P4 (generic multi-codec vendor build) |
| 31 | `wcd934x_dlkm` | WCD934x codec driver | P4 (generic multi-codec vendor build) |
| 32 | `wcd937x_dlkm` | **WCD937x codec driver (active on `ginkgo`)** | P3 — DTBO #14 `wcd937x-codec` |
| 33 | `wcd937x_slave_dlkm` | WCD937x SoundWire slave (`0x1170223`/`0x1170224`) | P3 — active TX/RX slaves in DTBO #14 |
| 34 | `machine_dlkm` | SoC ASoC machine driver (`trinket-asoc`) | P3 — DAI links & mixer controls expected by MIUI AudioHAL |
| 35 | `max98937_dlkm` | Maxim speaker smart amp (`max98927@3a` in DTBO #14) | P3 — I2C amp init & calibration |
| 36 | `cpe_lsm_dlkm` | CPE Listen Sound Model (hotword) | P4 |

---

## 5. Firmware Artifacts to Inspect (Read-Only)

| File (`devices/redminote8/stockfirmware/images/`) | Size | Analysis Goal in IDA 9.5 |
|---|---:|---|
| `abl.elf` | `221,184` B | Bootloader handoff state (`x0`=DTB, MMU/cache state, active splash FB, clock votes, `fastboot boot` limits) |
| `hyp.mbn` | `369,800` B | EL2 QHEE trap/SMC handler boundaries, SMCCC/PSCI functions available to EL1 |
| `tz.mbn` | `2,007,040` B | EL3 SCM dispatch IDs (read-only interface documentation for `drivers/firmware/qcom`) |
| `devcfg.mbn` | `42,728` B | SoC hardware configuration / SMMU / access-control policy hints |
| `dtbo.img` | `8,388,608` B | Overlay index `14` (`qcom,trinket-idp`) full peripheral overrides |
| `xbl.elf` / `xbl_config.elf` | `3.5 MB` / `49 KB` | Early DDR/clock init reference only |
