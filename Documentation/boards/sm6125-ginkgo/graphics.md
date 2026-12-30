# Redmi Note 8 (`ginkgo`): display and GPU

Status: host unit tests only. **Nothing here has run on the phone**, and QEMU
has neither block.

## Boot arguments

Both checks are off by default.

| Argument | Effect |
|---|---|
| `rusnux.display=takeover` | Reads the bootloader's DPU pipeline, logs the mode, then unmasks and polls one vsync (writes only the MDP interrupt enable/clear registers). Skipped without `cont_splash_region`. |
| `rusnux.gpu=probe` | Enables GPU GDSCs and branch clocks, reads SMMU `IDR0/1` and `RBBM_STATUS`. |

## Where the numbers come from

| Data | Source | Verified |
|---|---|---|
| MDP, KGSL, SMMU, GPUCC windows | live DT | DTB 8 |
| CTL, mixer, SSPP, INTF block offsets | `qcom,sde-*-off` | DTB 8 |
| GDSC offsets (`0x106c`, `0x100c`) | `qcom,gdsc` nodes | DTB 8 |
| GCC and GPUCC CBCR offsets | `clk_branch` tables in stock `Image` (RELA applied) | static analysis |
| SMMU register layout | ARM IHI 0062 | specification |
| Registers inside DPU blocks, DSI, a6xx, KGSL ioctl numbers | public layouts | `TODO(re)` |

The panel nodes and their `qcom,mdss-dsi-on-command` sequences are in DTBO 14;
`drivers/gpu/drm/msm/dsi/dsi_host.rs` parses that format.

## Not implemented

- Display: PHY/PLL and timing-engine modeset, panel reset and power rails,
  DRM/KMS `/dev/dri/card0`, IRQ wiring of MDSS (SPI 186).
- Page flipping outside `cont_splash_region`: the display IOMMU stream
  (`0x400`) is not configured, and the region holds one 1080x2340 frame.
- GPU: SQE firmware loading, zap shader (PAS 13) and leaving secure mode,
  A610 clock-gating/protect/UCHE tables, GPU PLL and frequency scaling,
  IRQ wiring (SPI 177). Submission cannot work on hardware before these.
- KGSL: `/dev/kgsl-3d0` node, `mmap`, a `GpuBackend` over real pages, the
  `GPUOBJ_*` ioctls current userspace uses, and hardware per-process page tables
  / SM6125 SMMU context-bank programming (`TODO(re)`). Per-owner
  `GpuAddressSpace` isolation is implemented at the `KgslDevice`/`GpuBackend`
  boundary in `drivers/gpu/msm/kgsl.rs`.
