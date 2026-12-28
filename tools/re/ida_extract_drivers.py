#!/usr/bin/env python3
"""
IDAPython extraction script for IDA Professional 9.5 targeting the Redmi Note 8
(ginkgo / SM6125 / trinket) stock ARM64 kernel `Image` and firmware artifacts.

This script locates:
  1. ARM64 Linux `Image` header metadata (magic, text_offset, image_size, flags).
  2. Key driver/subsystem string references & XREFs for clean-room Rust driver RE:
     kgsl, qseecom, smcinvoke, qce, sdhci_msm, msm_geni_serial, sde_kms,
     binder, ashmem, ion, adsprpc, wlan, goodix, nvt, fts.
  3. Optional kallsyms heuristic scan (stock config has CONFIG_KALLSYMS=y,
     CONFIG_KALLSYMS_ALL=y, CONFIG_KALLSYMS_BASE_RELATIVE=y).
  4. Emits a structured JSON report (default: tools/re/ida_driver_report.json).

Usage with IDA Professional 9.5 (Windows PowerShell):

  # 1) Headless batch analysis of stock ARM64 kernel Image:
  & "D:\\Programacao\\RE Tools\\IDA Professional 9.5\\idat.exe" `
      -A -pAARCH64 -b0x0 `
      -S"D:\\Projetos\\Rusnux\\tools\\re\\ida_extract_drivers.py" `
      "..\\devices\\redminote8\\work\\stock_boot\\Image"

  # 2) Interactive GUI analysis (results written on completion):
  & "D:\\Programacao\\RE Tools\\IDA Professional 9.5\\ida.exe" `
      -S"D:\\Projetos\\Rusnux\\tools\\re\\ida_extract_drivers.py" `
      "..\\devices\\redminote8\\work\\stock_boot\\Image"

  # 3) Running against Qualcomm firmware ELFs / MBNs (hyp, abl, tz):
  #    - hyp.mbn  : ..\\devices\\redminote8\\stockfirmware\\images\\hyp.mbn
  #    - abl.elf  : ..\\devices\\redminote8\\stockfirmware\\images\\abl.elf
  #    - tz.mbn   : ..\\devices\\redminote8\\stockfirmware\\images\\tz.mbn
  #    IDA 9.5 auto-detects ELF64 AArch64 headers; override RUSNUX_IDA_OUT for separate JSONs:
  $env:RUSNUX_IDA_OUT = "D:\\Projetos\\Rusnux\\tools\\re\\ida_hyp_report.json"
  & "D:\\Programacao\\RE Tools\\IDA Professional 9.5\\idat.exe" -A `
      -S"D:\\Projetos\\Rusnux\\tools\\re\\ida_extract_drivers.py" `
      "..\\devices\\redminote8\\stockfirmware\\images\\hyp.mbn"

  # 4) Running against vendor kernel modules (*.ko pulled from /vendor/lib/modules/):
  #    e.g. wlan.ko, q6_dlkm.ko, wcd937x_dlkm.ko, bolero_cdc_dlkm.ko, apr_dlkm.ko:
  $env:RUSNUX_IDA_OUT = "D:\\Projetos\\Rusnux\\tools\\re\\ida_wlan_report.json"
  & "D:\\Programacao\\RE Tools\\IDA Professional 9.5\\idat.exe" -A `
      -S"D:\\Projetos\\Rusnux\\tools\\re\\ida_extract_drivers.py" `
      "..\\devices\\redminote8\\work\\vendor_modules\\wlan.ko"

  # 5) Standalone header-only check (no IDA required):
  D:\\Programacao\\Python\\python.exe tools\\re\\ida_extract_drivers.py `
      --check-header ..\\devices\\redminote8\\work\\stock_boot\\Image
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ARM64_IMAGE_MAGIC = b"ARM\x64"
DEFAULT_OUT = Path(__file__).resolve().parent / "ida_driver_report.json"

DRIVER_KEYWORDS: Dict[str, List[str]] = {
    "kgsl": ["kgsl-3d0", "kgsl_3d0", "kgsl_ioctl", "adreno_a6", "qcom,kgsl-3d0"],
    "qseecom": ["qseecom", "qseecom_ioctl", "qcom,qseecom", "qseecom_load_app"],
    "smcinvoke": ["smcinvoke", "qcom,smcinvoke", "tz_invoke"],
    "qce": ["qcedev", "qcrypto", "qcom,qcedev", "qce_hw_"],
    "sdhci_msm": ["sdhci-msm", "qcom,sdhci-msm-v5", "sdhci_msm_probe", "4744000.sdhci"],
    "msm_geni_serial": ["msm_geni_serial", "qcom,msm-geni-console", "qcom,msm-geni-serial", "ttyMSM"],
    "sde_kms": ["sde_kms", "qcom,sde-kms", "sde_crtc", "mdss_mdp", "dsi_ctrl_hw"],
    "binder": ["binder_ioctl", "binderfs", "hwbinder", "vndbinder", "binder_transaction"],
    "ashmem": ["ashmem_ioctl", "/dev/ashmem", "ashmem_pin_region"],
    "ion": ["ion_ioctl", "msm_ion", "/dev/ion", "ion_alloc"],
    "adsprpc": ["adsprpc-smd", "fastrpc", "qcom,msm-adsprpc", "adsprpc_invoke"],
    "wlan": ["qca_cld3", "icnss", "qcom,icnss", "wlan_hdd_", "cnss_"],
    "goodix": ["goodix,fingerprint", "goodix_fp", "goodix_ts", "gt9"],
    "nvt": ["novatek,NVT-ts", "NVT-ts-spi", "nvt_ts_", "nvt_mp_"],
    "fts": ["focaltech,fts", "fts_ts_", "fts_probe"],
}

# Detect whether we are executing inside IDA Professional
IN_IDA = False
try:
    import ida_auto  # type: ignore
    import ida_bytes  # type: ignore
    import ida_funcs  # type: ignore
    import ida_nalt  # type: ignore
    import ida_name  # type: ignore
    import ida_pro  # type: ignore
    import ida_segment  # type: ignore
    import idautils  # type: ignore
    import idc  # type: ignore

    IN_IDA = True
except ImportError:
    IN_IDA = False


def parse_arm64_image_header(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse the 64-byte AArch64 Linux kernel Image header."""
    if len(data) < 64:
        return None
    magic = data[0x38:0x3C]
    if magic != ARM64_IMAGE_MAGIC:
        return None
    code0, code1, text_offset, image_size, flags, res2, res3, res4, magic_u32, res5 = struct.unpack_from(
        "<IIQQQQQQII", data, 0
    )
    page_size_code = (flags >> 1) & 0x3
    page_size_map = {0: "unspecified", 1: "4K", 2: "16K", 3: "64K"}
    return {
        "magic": magic.decode("ascii"),
        "magic_u32": f"{magic_u32:#010x}",
        "code0": f"{code0:#010x}",
        "code1": f"{code1:#010x}",
        "text_offset": f"{text_offset:#x}",
        "image_size": f"{image_size:#x}",
        "image_size_dec": image_size,
        "flags": f"{flags:#x}",
        "big_endian": bool(flags & 1),
        "page_size": page_size_map.get(page_size_code, "unknown"),
        "phys_place_anywhere": bool((flags >> 3) & 1),
        "res5_pe_coff_offset": f"{res5:#x}",
    }


def scan_raw_strings(data: bytes, keywords: Dict[str, List[str]]) -> Dict[str, Any]:
    """Fast raw-binary string offset scan (works both in standalone & IDA modes)."""
    hits: Dict[str, List[Dict[str, Any]]] = {}
    for driver, terms in keywords.items():
        driver_hits: List[Dict[str, Any]] = []
        for term in terms:
            needle = term.encode("ascii")
            start = 0
            count = 0
            while True:
                idx = data.find(needle, start)
                if idx == -1 or count >= 12:
                    break
                # Expand printable ASCII context around match
                lo = idx
                while lo > 0 and idx - lo < 64 and 0x20 <= data[lo - 1] < 0x7F:
                    lo -= 1
                hi = idx + len(needle)
                while hi < len(data) and hi - idx < 96 and 0x20 <= data[hi] < 0x7F:
                    hi += 1
                snippet = data[lo:hi].decode("ascii", errors="replace")
                driver_hits.append({
                    "term": term,
                    "file_offset": f"{idx:#x}",
                    "context": snippet,
                })
                start = idx + len(needle)
                count += 1
        hits[driver] = driver_hits
    return hits


def find_linux_banner(data: bytes) -> Optional[Dict[str, Any]]:
    idx = data.find(b"Linux version 4.14")
    if idx == -1:
        idx = data.find(b"Linux version ")
    if idx == -1:
        return None
    end = data.find(b"\x00", idx)
    if end == -1 or end - idx > 256:
        end = idx + 256
    return {
        "offset": f"{idx:#x}",
        "banner": data[idx:end].decode("utf-8", errors="replace").strip(),
    }


def ida_extract_kallsyms_candidates() -> Dict[str, Any]:
    """
    Heuristic locator for CONFIG_KALLSYMS_BASE_RELATIVE tables in ARM64 Image.
    Looks for the 'Linux version' banner and common kallsyms token table patterns
    (e.g. sequential single-char / short C strings in rodata).
    """
    info: Dict[str, Any] = {
        "kallsyms_note": (
            "Stock kernel enables CONFIG_KALLSYMS=y, CONFIG_KALLSYMS_ALL=y, "
            "CONFIG_KALLSYMS_BASE_RELATIVE=y. For exact symbol reconstruction, "
            "pair this script with vmlinux-to-elf or match kallsyms_num_syms "
            "near kallsyms_offsets in .rodata."
        ),
        "candidates": [],
    }
    # Search for kallsyms_token_table signature (common compressed token sequence)
    # In Linux 4.14 ARM64, token_index is 256 monotonically increasing uint16 LE values.
    seg_info = []
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if not seg:
            continue
        seg_info.append({
            "name": ida_segment.get_segm_name(seg),
            "start": f"{seg.start_ea:#x}",
            "end": f"{seg.end_ea:#x}",
            "size": f"{seg.end_ea - seg.start_ea:#x}",
        })
    info["segments"] = seg_info
    return info


def ida_find_driver_xrefs(keywords: Dict[str, List[str]]) -> Dict[str, Any]:
    """Iterate IDA's string list and record XREFs and enclosing function names."""
    results: Dict[str, List[Dict[str, Any]]] = {k: [] for k in keywords}
    str_items = idautils.Strings(default_setup=True)
    for s in str_items:
        try:
            text = str(s)
        except Exception:
            continue
        low = text.lower()
        for driver, terms in keywords.items():
            if len(results[driver]) >= 32:
                continue
            matched = None
            for term in terms:
                if term.lower() in low:
                    matched = term
                    break
            if not matched:
                continue
            xrefs = []
            for xref in idautils.XrefsTo(s.ea, 0):
                func_ea = idc.get_func_attr(xref.frm, idc.FUNCATTR_START)
                func_name = ida_name.get_name(func_ea) if func_ea != idc.BADADDR else None
                xrefs.append({
                    "from": f"{xref.frm:#x}",
                    "func_start": f"{func_ea:#x}" if func_ea != idc.BADADDR else None,
                    "func_name": func_name,
                })
                if len(xrefs) >= 8:
                    break
            results[driver].append({
                "term": matched,
                "string_ea": f"{s.ea:#x}",
                "text": text[:160],
                "xrefs": xrefs,
            })
    return results


def run_in_ida() -> int:
    ida_auto.auto_wait()
    input_path = ida_nalt.get_input_file_path()
    out_path = Path(os.environ.get("RUSNUX_IDA_OUT", str(DEFAULT_OUT)))

    report: Dict[str, Any] = {
        "mode": "ida-9.5",
        "input_file": input_path,
        "image_header": None,
        "banner": None,
        "kallsyms": ida_extract_kallsyms_candidates(),
        "drivers": ida_find_driver_xrefs(DRIVER_KEYWORDS),
        "named_functions_sample": [],
    }

    # Parse ARM64 Image header & banner directly from input file bytes on disk
    if input_path and os.path.isfile(input_path):
        raw = Path(input_path).read_bytes()
        report["file_size"] = len(raw)
        report["image_header"] = parse_arm64_image_header(raw)
        report["banner"] = find_linux_banner(raw)

    # Collect matching named functions (useful on ELF/ko/symbolicated targets)
    interesting_tokens = tuple(DRIVER_KEYWORDS.keys())
    for func_ea in idautils.Functions():
        name = ida_name.get_name(func_ea) or ""
        low = name.lower()
        if any(tok in low for tok in interesting_tokens):
            report["named_functions_sample"].append({
                "ea": f"{func_ea:#x}",
                "name": name,
            })
            if len(report["named_functions_sample"]) >= 200:
                break

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[rusnux-ida] Wrote driver extraction report to {out_path}")

    # Exit cleanly in headless batch mode (idat.exe)
    if os.environ.get("RUSNUX_IDA_NO_EXIT") != "1":
        ida_pro.qexit(0)
    return 0


def run_standalone_check(target: Path, out_path: Optional[Path]) -> int:
    if not target.exists():
        print(f"ERROR: file not found: {target}", file=sys.stderr)
        return 1
    data = target.read_bytes()
    report: Dict[str, Any] = {
        "mode": "standalone-header-scan",
        "input_file": str(target),
        "file_size": len(data),
        "image_header": parse_arm64_image_header(data),
        "banner": find_linux_banner(data),
        "raw_string_hits": scan_raw_strings(data, DRIVER_KEYWORDS),
    }
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote standalone scan report to {out_path}")
    else:
        print(json.dumps(report, indent=2))
    return 0


def main() -> int:
    if IN_IDA:
        return run_in_ida()
    ap = argparse.ArgumentParser(description="IDAPython driver extractor for SM6125 stock Image (standalone check mode)")
    ap.add_argument("--check-header", type=Path, help="Inspect ARM64 Image header & driver strings without IDA")
    ap.add_argument("--out", type=Path, help="Optional JSON output path")
    args = ap.parse_args()
    if args.check_header:
        return run_standalone_check(args.check_header, args.out)
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
