# SM6125 (`ginkgo` / `trinket`) Reverse Engineering Findings

> Binary analysis of stock `Image` (`4.14.190-perf`, `35,795,456` B), `dtb` index `8`, and `abl.elf`.
> Machine-readable output: [`tools/re/ida_findings.json`](../../../tools/re/ida_findings.json).
> Extraction script: [`tools/re/extract_sm6125_offsets.py`](../../../tools/re/extract_sm6125_offsets.py).
> Full `kallsyms` dump (gitignored): `re-work/ginkgo_kallsyms.txt` (**109,929 symbols**).

---

## 1. Kallsyms Reconstruction (VERIFIED)

> **IDA 9.5 headless note**: `idat.exe -A -S... abl.elf` returned `IDA_EXIT=1` (`unknown file extension` for `.py` in this IDA 9.5 installation because IDAPython is not registered/enabled in batch CLI without `idapyswitch` configuration). Because of that, all verified offsets below were extracted deterministically via `tools/re/extract_sm6125_offsets.py` + `llvm-objcopy`/`llvm-objdump` directly against `work/stock_boot/Image` and `stock_boot/dtb` index 8.

Stock `config.gz` enables `CONFIG_KALLSYMS=y`, `CONFIG_KALLSYMS_ALL=y`, `CONFIG_KALLSYMS_BASE_RELATIVE=y`.

| Table | File Offset in `Image` | Notes |
|---|---:|---|
| `kallsyms_offsets` | `0x01680600` | `109,929` × `u32` LE relative to `_text` (`0xffffff8008080000`) |
| `kallsyms_num_syms` | `0x016ebd00` | `109,929` (`0x1ad69`) |
| `kallsyms_names` | `0x016ebe00` | Token-compressed length-prefixed symbol strings |
| `kallsyms_markers` | `0x01851100` | `430` × `u64` LE |
| `kallsyms_token_table` | `0x01851f00` | `256` NUL-terminated ASCII tokens |
| `kallsyms_token_index` | `0x01852300` | `256` × `u16` LE |

Sanity check: `linux_banner` resolves to file offset `0x118000f` → `"Linux version 4.14.190-perf-gceaf914a4ae..."`.

---

## 2. VERIFIED Offsets, IOCTLs, IDs & Tables (from Binary / DTB #8)

### 2.1 `smcinvoke` (`/dev/smcinvoke`)
- **Source**: `smcinvoke_ioctl` (`foff=0x055bb48`, `va=0xffffff80085dbb48`, `size=0x21f8`).
- **Magic**: **`0x98`** (`mov w9, #0x9800; movk w9, #0xc018, lsl #16`).
- **IOCTLs** (exact 32-bit encoded commands):
  - `nr 0`: `0xc0189800` (`_IOWR(0x98, 0, 0x18)`) — `INVOKE_REQ`
  - `nr 1`: `0xc0189801` (`_IOWR(0x98, 1, 0x18)`) — `ACCEPT_REQ`
  - `nr 2`: `0xc0309802` (`_IOWR(0x98, 2, 0x30)`) — `SERVER_REQ`
  - `nr 3`: `0xc0049803` (`_IOWR(0x98, 3, 0x04)`) — `ACK_LOCAL_OBJ`
  - `nr 4`: `0xc0049804` (`_IOWR(0x98, 4, 0x04)`) — `LOG`

### 2.2 `qce` / `qcedev` (`/dev/qce`)
- **Source**: `qcedev_ioctl` (`foff=0x07dd228`, `va=0xffffff800885d228`, `size=0x1348`).
- **Magic**: **`0x87`** (NOT `'Q'`!).
- **IOCTLs** (exact encoded commands from switch & jump table at `0xffffff80095a8d7c`):
  - `0xc1408703..0xc1408709` (`_IOWR(0x87, 3..9, 0x140)`, jump table via `add w8, w22, #0x3ebf78fd; cmp w8, #6`)
  - `0xc2a08701..0xc2a08702` (`add w8, w22, #0x3d5f78ff; cmp w8, #2`)
  - `0xc1488709` (`_IOWR(0x87, 9, 0x148)`)
  - `0xc148870a` (`_IOWR(0x87, 10, 0x148)`)
  - `0xc044870b` (`_IOWR(0x87, 11, 0x44)`)
- **Device tag**: `0x56434544` (`"DEVC"` LE check at `0xffffff800885d29c`).
- **DT bases**: crypto `0x01b20000` (`0x20000`), BAM `0x01b04000` (`0x24000`), SPI `247`.

### 2.3 `kgsl` / Adreno 610 (`5900000.kgsl-3d0`)
- **`ADRENO_CHIPID`**: **`0x06010000`** (DTB #8 `qcom,chipid = [100728832]`; rodata `@ 0x1593da0`; `adreno_is_a610` `@ 0x741e28` compares `cmp w8, #0x262` = `610`).
- **Zap shader**: `"a610_zap"` (`foff=0x19190d4`), PAS ID **`13`** (`qcom,kgsl-hyp`).
- **GMU vs wrapper**: **Wrapper path** — DTB #8 has **no** standalone `qcom,kgsl-gmu` node; `Image` includes `a6xx_gmu_wrapper_registers` (`foff=0x1522b48`).
- **CP ringbuffer dword offsets** observed in `a6xx_rb_start` (`0x73d7f8`):
  - `0x830` (`byte 0x20c0`) — `CP_RB_RPTR_ADDR_LO`
  - `0x831` (`byte 0x20c4`) — `CP_RB_RPTR_ADDR_HI`
  - `0x808` (`byte 0x2020`) — `CP_RB_WPTR` / RB control register write
- **DT tuning**: `highest-bank-bit=14`, `ubwc-mode=1`, `snapshot-size=0x100000`, `bus-width=32`, `min-access-length=64`, `idle-timeout=80`.

### 2.4 `sdhci_msm` v5 (`4744000.sdhci`)
- **Source**: `sdhci_msm_offset_mci_removed` (`foff=0x2185d50`, confirmed by `msm_init_cm_dll` `@ 0xb84b38`).

| Register Field | v5 Offset (MCI removed) | v4 Offset (MCI present) |
|---|---:|---:|
| `core_ddr_config` | `0x000` | `0x1b8` |
| `core_dll_config` | **`0x200`** | `0x100` |
| `core_dll_status` | **`0x208`** | `0x108` |
| `core_vendor_spec` | **`0x20c`** | `0x10c` |
| `core_vendor_spec_func2` | `0x210` | `0x110` |
| `core_vendor_spec_adma_err_addr0` | `0x214` | `0x114` |
| `core_vendor_spec_adma_err_addr1` | `0x218` | `0x118` |
| `core_vendor_spec_capabilities0` | `0x21c` | `0x11c` |
| `core_ddr_200_cfg` | `0x224` | `0x184` |
| `core_pwrctl_status` | **`0x240`** | `0x0dc` |
| `core_pwrctl_mask` | **`0x244`** | `0x0e0` |
| `core_pwrctl_clear` | **`0x248`** | `0x0e4` |
| `core_pwrctl_ctl` | **`0x24c`** | `0x0e8` |
| `core_vendor_spec3` | **`0x250`** | `0x1b0` |
| `core_dll_config_2` | **`0x254`** | `0x1b4` |
| `core_dll_config_3` | **`0x258`** | `0x1b8` |
| `core_ddr_config_old` | `0x25c` | `0x1bc` |
| `core_hc_mode` | `0x35c` | `0x030` |
| `core_testbus_config` | `0x358` | `0x124` |
| `core_ddr_config_2` | `0x388` | `0x000` |

### 2.5 `spmi_pmic_arb` v5 (`1c40000.spmi`)
- **Source**: `pmic_arb_offset_v5` (`foff=0x837d70`, `va=0xffffff80088b7d70`).
- **Owner channel stride** (`core` / `chnls`): **`0x10000`** (`lsl w0, w0, #16` at `0xffffff80088b7dd8`).
- **Observer stride** (`obsrvr`): **`0x80`** per APID + `ee << 16` (`ubfiz w9, w0, #7, #16; add w0, w9, w8, lsl #16` at `0xffffff80088b7db4`).
- **PPID → APID lookup**: `table[(sid << 8) | ((addr >> 8) & 0xff)]`, bit 15 = valid, bits `14:0` = APID.

### 2.6 `gcc_trinket` (`0x01400000`, size `0x1f0000`)
- **Source**: `clk_branch2` / `clk_rcg2` structs in `.data` (`0x201e218..0x201fc88`).

| Clock | CBCR Offset | RCG2 `cmd_rcgr` |
|---|---:|---:|
| `gcc_sdcc1_apps_clk` | `0x38004` | `0x38028` |
| `gcc_sdcc1_ahb_clk` | `0x38008` | — |
| `gcc_sdcc1_ice_core_clk` | `0x3800c` | — |
| `gcc_sdcc2_apps_clk` | `0x1e004` | — |
| `gcc_sdcc2_ahb_clk` | `0x1e008` | — |
| `gcc_qupv3_wrap_0_m_ahb_clk` | `0x1f004` | — |
| `gcc_qupv3_wrap_0_s_ahb_clk` | `0x1f008` | — |
| `gcc_qupv3_wrap0_core_clk` | `0x1f00c` | — |
| `gcc_qupv3_wrap0_core_2x_clk` | `0x1f014` | — |
| `gcc_qupv3_wrap0_s0..s5_clk` | `0x1f144, 0x1f274, 0x1f3a4, 0x1f4d4, 0x1f604, 0x1f734` | `s4 = 0x1f608` |
| `gcc_qupv3_wrap1_core_clk` | `0x3900c` | — |
| `gcc_qupv3_wrap1_s0 / s4_clk` | `0x39144 / 0x39604` | — |
| `gcc_usb30_prim_master_clk` | `0x1a010` | `0x1a01c` |
| `gcc_usb30_prim_mock_utmi_clk` | `0x1a018` | — |
| `gcc_disp_ahb_clk` | `0x1700c` | — |
| `gcc_disp_hf_axi_clk` | `0x17020` | — |
| `gcc_gpu_cfg_ahb_clk` | `0x36004` | — |
| `gcc_gpu_memnoc_gfx_clk` | `0x3600c` | — |

### 2.7 TrustZone SCM PAS Commands & Subsystem PAS IDs
- **SCM PAS commands** (service `0x02`, verified in `__qcom_scm_pas_*` `@ 0xb9f2b0..0xb9f4d0`):
  - `PAS_INIT_IMAGE = 0x01` (`arginfo = 0x82`)
  - `PAS_MEM_SETUP = 0x02`
  - `PAS_AUTH_AND_RESET = 0x05`
  - `PAS_SHUTDOWN = 0x06`
  - `PAS_IS_SUPPORTED = 0x07`
- **DTB #8 `qcom,pas-id` assignments**:
  - `adsp` (`lpass@ab00000`) = **`1`**
  - `modem` (`mss@6080000`) = **`4`**
  - `venus` (`venus@5ae0000`) = **`9`**
  - `a610_zap` (`kgsl-hyp`) = **`13`**
  - `ipa_fws` (`ipa_fws`) = **`15`**
  - `cdsp` (`turing@b300000`) = **`18`**

### 2.8 ION Vendor Heap IDs (DTB #8 `/soc/qcom,ion`)
| Heap ID | Type | Memory Region |
|---:|---|---|
| `9` | `SYSTEM_SECURE` | *(none)* |
| `10` | `HYP_CMA` | `secure_display_region` |
| `14` | `SECURE_CARVEOUT` | *(none)* |
| `19` | `DMA` | `qseecom_ta_region` |
| `22` | `DMA` | `sdsp_region` |
| `25` | `SYSTEM` | *(none)* |
| `27` | `DMA` | `qseecom_region@5e400000` |

---

## 3. UNVERIFIED / Still `TODO(re)`
- **`tzlog`**: exact `tzbsp_diag_t` struct offsets (header/ring/pos) — `tz_log_probe` (`0xba3af8`) reads `hyplog-address-offset` & `hyplog-size-offset` from DT and registers `/proc/tzdbg`.
- **`qce`**: internal crypto engine registers & BAM pipe descriptor layout (only ioctl magic `0x87` + commands verified).
- **`kgsl`**: exact `CP_RB_BASE`/`RPTR`/`WPTR` byte offsets (beyond `0x830`/`0x831`/`0x808`) and `kgsl-smmu` `IDR1` CB count.
- **`qcom_geni`**: internal TX/RX FIFO register offsets & default `se_clk_hz`/oversampling (console write helper inlined inside `msm_geni_serial`).
- **`simplefb`**: exact ABL splash framebuffer pixel format & stride (`abl.elf` has no plain ASCII `ARGB`/`RGB888` strings; confirm via MDP `SSPP_SRC_FORMAT` or live `fastboot boot` test).

### 2.9 `APSS WDT` (`qcom,wdt@f017000`, `qcom,msm-watchdog`, DTB #8)
- **Source**: `msm_trigger_wdog_bite` (`foff=0x53a738`), `msm_watchdog_probe` (`foff=0x53b114..0x53b230`), `wdog_disable` (`foff=0x53b800`), `msm_watchdog_resume` (`foff=0x53ba38`).
- **Base / Size**: `0x0F01_7000` / `0x1000`.
- **Clock (`wdt_hz @ 0x202e360`)**: **`32,765 Hz`** (`0x7ffd`).
- **Counter width (live-verified on `ginkgo`, `c95da20`)**: **20-bit** (`WDT_MAX_TICKS = 0x000F_FFFF`, max `≈ 31.99s`). Writing `55 * 32765` (`0x1B_7F5B`) and `60 * 32765` (`0x1D_FF4C`) read back masked to `753,499` (`0x0B_7F5B` = `23.0s`) and `917,324` (`0x0D_FF4C` = `28.0s`).
- **Registers**: `WDT_RST = +0x04`, `WDT_CTL = +0x08` (`bit 0 = enable`, `bit 1 = wakeup_enable`), `WDT_STS = +0x0C`, `WDT_BARK_TIME = +0x10`, `WDT_BITE_TIME = +0x14`.
