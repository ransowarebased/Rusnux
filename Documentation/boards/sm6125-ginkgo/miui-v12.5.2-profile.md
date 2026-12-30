# Redmi Note 8 (`ginkgo` / SM6125) — MIUI `V12.5.2.0.RCOMIXM` Userspace Profile

This profile archives the device- and distribution-specific contract table
previously kept in `arch/arm64/boards/sm6125-ginkgo/miui_contracts.rs`.
Generic interface definitions now live in [`Documentation/ABI/`](../../ABI/README).

- **Device**: Xiaomi Redmi Note 8 (`ginkgo`, Qualcomm `SM6125` / Snapdragon 665 / `trinket`)
- **Userspace**: Android 11 (SDK 30), MIUI `V12.5.2.0.RCOMIXM` (`RKQ1.201004.002`), patch `2022-02-01`
- **Reference stock kernel**: `4.14.190-perf-gceaf914a4ae1-dirty` (AArch64, 4K pages, `VA_BITS=39`)
- **Hardware facts**:
  - CPU: `8x Kryo 260` (4x little `0x51:0x801` + 4x big `0x51:0x800`)
  - RAM: `~3.7 GiB` (`3,720,708 kB` reported by stock kernel)
  - GPU: `Adreno 610` (`5900000.kgsl-3d0`, `gpu_region@57515000`, `59a0000.kgsl-smmu`)
  - PMIC: `PM6125` (sid 0/1) + `PMI632` (sid 2/3) over SPMI Arbiter v5 (`1c40000.spmi`)
  - Console: `ro.boot.console=ttyMSM0` (GENI SE UART at `0x04a90000`)
- **Evidence source**: `..\devices\redminote8\docs\kernel-and-mitigations.md`

---

## Storage encryption and verification

Read from the stock `recovery.img` ramdisk and `vbmeta.img`:

- `miui.factoryreset.fstab` mounts `/data` as f2fs with
  `fileencryption=ice,wrappedkey`. The master keys are hardware-wrapped and
  usable only through the inline crypto engine (ICE), so software fscrypt
  cannot read the stock `userdata`.
- `prop.default` has `ro.product.first_api_level=28`, which implies fscrypt
  policy version 1. `TODO(re)`: confirm the contents and names modes against
  an on-disk encryption context.
- `vbmeta.img` describes the `vendor` hashtree with `sha1`.
- `TODO(re)`: SCM calls that program ICE key slots and derive the software
  secret for file names.

---

## 1. `/dev/*` Ownership, Modes, and SELinux Notes

| Path | Kind | Mode | Owner:Group | Ioctl Magic | Symlink Target | Subsystem | Notes (ginkgo / MIUI V12.5.2.0) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `/dev/binderfs` | dir | `0755` | `root:root` | `'b'` (`0x62`) | — | `drivers/android` | `binderfs` mount point (access restricted from `shell` SELinux domain) |
| `/dev/binder` | symlink | `0666` | `root:root` | `'b'` (`0x62`) | `/dev/binderfs/binder` | `drivers/android` | Android framework IPC |
| `/dev/hwbinder` | symlink | `0666` | `root:root` | `'b'` (`0x62`) | `/dev/binderfs/hwbinder` | `drivers/android` | Treble HAL IPC |
| `/dev/vndbinder` | symlink | `0666` | `root:root` | `'b'` (`0x62`) | `/dev/binderfs/vndbinder` | `drivers/android` | Vendor-to-vendor IPC |
| `/dev/ashmem` | char | `0666` | `root:root` | `0x77` (`__ASHMEMIOC`) | — | `drivers/staging/android` | Anonymous shared memory (pin/unpin) |
| `/dev/ion` | char | `0664` | `system:system` | `'I'` (`0x49`) | — | `drivers/staging/android/ion` | ION/dma-buf allocator for graphics, camera, and secure buffers |
| `/dev/kgsl-3d0` | char | `0666` | `system:system` | `0x09` (`KGSL_IOC_TYPE`) | — | `drivers/gpu` | Adreno 610 KGSL 3D GPU command submission |
| `/dev/qseecom` | char | `0660` | `system:drmrpc` | `0x97` (`QSEECOM_IOC_MAGIC`) | — | `drivers/trustzone` | QSEE / TrustZone shared buffer & TA communication |
| `/dev/smcinvoke` | char | `0660` | `system:drmrpc` | `0x98` (`SMCINVOKE_IOCTL_*`) | — | `drivers/trustzone` | Qualcomm SMC Invoke object IPC (verified from `stock_boot/Image`) |
| `/dev/qce` | char | `0660` | `system:drmrpc` | `0x87` (`qcedev`) | — | `drivers/trustzone` | Qualcomm Crypto Engine — FBE / Keymaster / inlinecrypt (verified from `stock_boot/Image`) |
| `/dev/diag` | char | `0660` | `system:vendor_qti_diag` | — | — | `drivers/modem` | Qualcomm diagnostic router |
| `/dev/adsprpc-smd` | char | `0664` | `system:system` | `'R'` (`0x52`, `FASTRPC_IOCTL_*`) | — | `drivers/audio` | FastRPC ADSP/CDSP IPC |
| `/dev/adsprpc-smd-secure` | char | `0644` | `system:system` | `'R'` (`0x52`, `FASTRPC_IOCTL_*`) | — | `drivers/audio` | Secure FastRPC ADSP/CDSP IPC |
| `/dev/ttyMSM0` | char | `0660` | `root:system` | `'T'` (`0x54`) | — | `drivers/console` | Primary GENI SE serial console (`ro.boot.console=ttyMSM0`) |
| `/dev/null` | char | `0666` | `root:root` | — | — | `kernel/vfs` | Discard sink / empty source |
| `/dev/zero` | char | `0666` | `root:root` | — | — | `kernel/vfs` | Zero byte source / anonymous mapping backing |
| `/dev/urandom` | char | `0666` | `root:root` | — | — | `kernel/vfs` | CSPRNG stream for bionic/OpenSSL/BoringSSL |
| `/dev/kmsg` | char | `0620` | `root:system` | — | — | `kernel/log` | Structured kernel log ring buffer (`logd`/`init`) |

Additional reference ioctl magic constants previously grouped with the
contract table: `EVDEV = 'E'`, `ALSA_PCM = 'A'`, `ALSA_CTL = 'U'`,
`DRM = 'd'`, `TTY = 'T'`, `FB = 'F'`.

---

## 2. `/proc/*` Entries (MIUI V12.5.2.0 Expectations)

| Path | Mode | Shell Readable | Purpose (ginkgo / MIUI V12.5.2.0) |
| --- | --- | --- | --- |
| `/proc/version` | `0444` | yes | Kernel release/version string |
| `/proc/cpuinfo` | `0444` | yes | 8x Kryo 260 topology & CPU features |
| `/proc/meminfo` | `0444` | yes | RAM totals/availability (~3.7 GiB) |
| `/proc/modules` | `0444` | yes | Loaded modules list (addresses masked to 0) |
| `/proc/config.gz` | `0444` | yes | Kernel configuration snapshot |
| `/proc/mounts` | `0444` | yes | Active mount table (symlink to `/proc/self/mounts`) |
| `/proc/cmdline` | `0440` | no | Boot command line (restricted from `shell`) |
| `/proc/self/maps` | `0444` | yes | Process virtual memory mappings (bionic/ART) |
| `/proc/self/status` | `0444` | yes | UID/GID/CapEff/Seccomp/NoNewPrivs |
| `/proc/sys/kernel/pid_max` | `0644` | yes | Maximum PID limit |
| `/proc/sys/kernel/perf_event_paranoid` | `0644` | yes | Perf restriction knob |

---

## 3. `/sys/*` Entries (MIUI V12.5.2.0 Expectations)

| Path | Mode | Shell Readable | Purpose (ginkgo / MIUI V12.5.2.0) |
| --- | --- | --- | --- |
| `/sys/firmware/devicetree/base` | `0555` | yes | Device Tree node directory names (contents protected) |
| `/sys/fs/selinux` | `0755` | yes | SELinux policy/status mount point |
| `/sys/bus/platform/drivers` | `0755` | yes | Platform driver registry (`arm-smmu`, `qseecom`, `sde_smmu`, `subsys-pil-tz`) |
| `/sys/devices/platform/soc` | `0755` | yes | SoC platform devices (`qseecom`, `kgsl-smmu`, `apps-smmu`, `tz-log`) |
| `/sys/kernel/tracing` | `0755` | no | Tracing hierarchy (protected from `shell`) |
| `/sys/class/graphics/fb0` | `0755` | yes | Framebuffer/display metadata |
| `/sys/class/power_supply` | `0755` | yes | Battery/charger status (`PM6125`/`PMI632`) |
