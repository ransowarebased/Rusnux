#!/usr/bin/env python3
"""
Exact kallsyms decoder + targeted ARM64 disassembly extractor for
Redmi Note 8 (ginkgo / SM6125 / trinket) stock Linux 4.14.190 `Image`.

Verified kallsyms layout (file offsets in `work/stock_boot/Image`):
  - kallsyms_offsets     @ 0x01680600 (109,929 x uint32 LE, relative to _text)
  - kallsyms_num_syms    @ 0x016ebd00 (109,929 = 0x1ad69)
  - kallsyms_names       @ 0x016ebe00 (length-prefixed token-compressed strings)
  - kallsyms_markers     @ 0x01851100 (430 x uint64 LE)
  - kallsyms_token_table @ 0x01851f00 (256 NUL-terminated ASCII tokens)
  - kallsyms_token_index @ 0x01852300 (256 x uint16 LE)

Note: `_text` in Image header is mapped at `0xffffff8008080000` (file_off == va - 0xffffff8008080000).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

IMAGE_PATH = Path(__file__).resolve().parents[3] / "devices/redminote8/work/stock_boot/Image"
OBJDUMP = Path(os.getenv("LLVM_OBJDUMP") or shutil.which("llvm-objdump") or "llvm-objdump")
RE_WORK = Path(__file__).resolve().parents[2] / "re-work"
KALLSYMS_TXT = RE_WORK / "ginkgo_kallsyms.txt"
DISASM_DIR = RE_WORK / "disasm"
FINDINGS_JSON = Path(__file__).resolve().parent / "ida_findings.json"

REL_BASE = 0xFFFFFF8008080000
OFFSETS_OFF = 0x01680600
NUM_SYMS = 109929
NAMES_OFF = 0x016EBE00
TT_OFF = 0x01851F00
TI_OFF = 0x01852300


def load_kallsyms(data: bytes) -> List[Tuple[int, str, str]]:
    ti = struct.unpack_from("<256H", data, TI_OFF)
    tokens = [data[TT_OFF + ti[k] : data.find(b"\x00", TT_OFF + ti[k])] for k in range(256)]
    offsets = struct.unpack_from(f"<{NUM_SYMS}I", data, OFFSETS_OFF)
    pos = NAMES_OFF
    syms: List[Tuple[int, str, str]] = []
    for i in range(NUM_SYMS):
        ln = data[pos]
        pos += 1
        raw = b"".join(tokens[b] for b in data[pos : pos + ln]).decode("ascii", errors="replace")
        pos += ln
        syms.append((offsets[i], raw[0], raw[1:]))
    return syms


OBJCOPY = Path(os.getenv("LLVM_OBJCOPY") or shutil.which("llvm-objcopy") or "llvm-objcopy")


def disasm_func(data: bytes, foff: int, size: int, name: str) -> str:
    DISASM_DIR.mkdir(parents=True, exist_ok=True)
    bin_path = DISASM_DIR / f"{name}.bin"
    obj_path = DISASM_DIR / f"{name}.o"
    bin_path.write_bytes(data[foff : foff + size])
    va = REL_BASE + foff
    subprocess.check_call(
        [
            str(OBJCOPY),
            "-I",
            "binary",
            "-O",
            "elf64-littleaarch64",
            "-B",
            "aarch64",
            "--set-section-flags",
            ".data=alloc,code,load",
            str(bin_path),
            str(obj_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    out = subprocess.check_output(
        [
            str(OBJDUMP),
            "-d",
            f"--adjust-vma={va:#x}",
            str(obj_path),
        ],
        text=True,
        errors="replace",
    )
    txt_path = DISASM_DIR / f"{name}.asm"
    txt_path.write_text(out, encoding="utf-8")
    return out


def main() -> int:
    RE_WORK.mkdir(parents=True, exist_ok=True)
    data = IMAGE_PATH.read_bytes()
    syms = load_kallsyms(data)

    # Save full kallsyms (file_off, VA, type, name)
    lines = [f"{REL_BASE + off:016x} {off:08x} {t} {n}" for off, t, n in syms]
    KALLSYMS_TXT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Decoded {len(syms):,} symbols -> {KALLSYMS_TXT}")

    # Build lookup maps
    by_name: Dict[str, List[Tuple[int, str]]] = {}
    for off, t, n in syms:
        by_name.setdefault(n, []).append((off, t))

    # Build sorted text symbol list to estimate function sizes
    text_syms = sorted([(off, n) for off, t, n in syms if t in ("t", "T") and off < len(data)])
    func_sizes: Dict[str, Tuple[int, int]] = {}
    for idx, (off, n) in enumerate(text_syms):
        if idx + 1 < len(text_syms):
            nxt = text_syms[idx + 1][0]
            sz = max(0, min(nxt - off, 0x4000))
        else:
            sz = 0x200
        if n not in func_sizes:
            func_sizes[n] = (off, sz)

    # Sanity check linux_banner
    if "linux_banner" in by_name:
        lb_off = by_name["linux_banner"][0][0]
        print("Verify linux_banner @", hex(lb_off), "->", data[lb_off : lb_off + 40])

    # Targets to disassemble for Round 2 TODO(re) verification
    disasm_targets = [
        "process_invoke_req",
        "smcinvoke_ioctl",
        "qcedev_ioctl",
        "qce_probe",
        "qce_hw_support",
        "tz_log_read",
        "msm_tz_log_probe",
        "_read_tz_log",
        "kgsl_ioctl",
        "adreno_a6xx_start",
        "a6xx_gmu_start",
        "a6xx_gmu_probe",
        "a6xx_init",
        "adreno_a6xx_hw_init",
        "msm_geni_serial_console_init",
        "msm_geni_serial_init",
        "msm_geni_serial_set_termios",
        "msm_geni_serial_console_write",
        "__msm_geni_serial_console_write",
        "msm_geni_serial_start_tx",
        "sdhci_msm_probe",
        "sdhci_msm_v5_variant_ops",
        "sdhci_msm_hs400_enhanced_strobe",
        "sdhci_msm_execute_tuning",
        "pmic_arb_read_cmd",
        "pmic_arb_write_cmd",
        "pmic_arb_offset_v5",
        "pmic_arb_fmt_cmd_v5",
        "spmi_pmic_arb_probe",
        "qcom_scm_pas_init_image",
        "qcom_scm_pas_auth_and_reset",
        "subsys_pil_tz_probe",
        "pil_boot",
        "msm_ion_custom_ioctl",
        "msm_ion_heap_create",
        "ion_ioctl",
        "sde_kms_hw_init",
        "mdp_parse_dt_splash_mem",
    ]

    found_syms: Dict[str, Dict[str, object]] = {}
    print("\n=== Key Driver Symbols ===")
    for name in disasm_targets:
        if name in func_sizes:
            off, sz = func_sizes[name]
            found_syms[name] = {
                "file_off": f"{off:#x}",
                "va": f"{REL_BASE + off:#x}",
                "size": f"{sz:#x}",
                "size_int": sz,
            }
            print(f"  {name:36s} foff={off:#09x} va={REL_BASE + off:#x} size={sz:#x}")
            if sz > 0:
                disasm_func(data, off, sz, name)
        elif name in by_name:
            off, t = by_name[name][0]
            found_syms[name] = {
                "file_off": f"{off:#x}",
                "va": f"{REL_BASE + off:#x}",
                "type": t,
            }
            print(f"  {name:36s} foff={off:#09x} va={REL_BASE + off:#x} type={t}")

    # Also search for key data/ioctl/clock/pas symbols by substring
    sub_groups = {
        "smcinvoke": "smcinvoke",
        "qcedev": "qcedev",
        "qce": "qce_",
        "tz_log": "tz_log",
        "tzbsp": "tzbsp",
        "a610": "a610",
        "a6xx": "a6xx",
        "adreno_a6": "adreno_a6",
        "gmu_wrapper": "gmu_wrapper",
        "geni_serial": "geni_serial",
        "sdhci_msm": "sdhci_msm_",
        "pmic_arb": "pmic_arb",
        "gcc_trinket": "gcc_trinket",
        "trinket_clk": "trinket",
        "pas_": "scm_pas",
        "ion_heap": "ion_heap",
        "msm_ion": "msm_ion",
        "splash": "splash",
    }
    matches: Dict[str, List[Dict[str, str]]] = {}
    print("\n=== Substring Match Counts ===")
    for k, pat in sub_groups.items():
        hits = [(off, t, n) for off, t, n in syms if pat in n.lower()]
        matches[k] = [
            {"name": n, "type": t, "file_off": f"{off:#x}", "va": f"{REL_BASE + off:#x}"}
            for off, t, n in hits[:60]
        ]
        print(f"  {k:16s}: {len(hits):4d} symbols")

    out = {
        "image_path": str(IMAGE_PATH),
        "rel_base": f"{REL_BASE:#x}",
        "num_syms": NUM_SYMS,
        "found_syms": found_syms,
        "matches": matches,
    }
    (RE_WORK / "kallsyms_targets.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {RE_WORK / 'kallsyms_targets.json'} and disasms in {DISASM_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
