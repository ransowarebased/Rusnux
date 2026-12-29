#!/usr/bin/env python3
"""
Pure-Python Flattened Device Tree (FDT) parser for Rusnux (ginkgo / SM6125).

Parses concatenated FDT blobs in Qualcomm stock boot `dtb` (and optionally
Android `dtbo.img` overlay table) to extract exact physical addresses, sizes,
IRQs, compatibles, and reserved-memory ranges into:
  - tools/re/ginkgo_dt_map.json
  - Documentation/boards/sm6125-ginkgo/ginkgo-dt-map.md

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 0x00000001
FDT_END_NODE = 0x00000002
FDT_PROP = 0x00000003
FDT_NOP = 0x00000004
FDT_END = 0x00000009

DT_TABLE_MAGIC = 0xD7B7AB1E

DEFAULT_DTB_PATH = Path(__file__).resolve().parents[3] / "devices/redminote8/work/stock_boot/dtb"
DEFAULT_DTBO_PATH = Path(__file__).resolve().parents[3] / "devices/redminote8/stockfirmware/images/dtbo.img"
DEFAULT_JSON_OUT = Path(__file__).resolve().parent / "ginkgo_dt_map.json"
DEFAULT_MD_OUT = Path(__file__).resolve().parents[2] / "Documentation" / "boards" / "sm6125-ginkgo" / "ginkgo-dt-map.md"

TARGET_DTB_INDEX = 8
TARGET_DTBO_INDEX = 14


def align4(x: int) -> int:
    return (x + 3) & ~3


def cstring(buf: bytes, offset: int) -> str:
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def decode_strings(raw: bytes) -> List[str]:
    if not raw:
        return []
    parts = raw.split(b"\x00")
    out = [p.decode("utf-8", errors="replace") for p in parts if p]
    return out


def decode_u32_list(raw: bytes) -> List[int]:
    if len(raw) % 4 != 0:
        return []
    return list(struct.unpack(f">{len(raw) // 4}I", raw))


def read_cells(cells: List[int], idx: int, count: int) -> int:
    val = 0
    for i in range(count):
        val = (val << 32) | cells[idx + i]
    return val


@dataclass
class FdtHeader:
    magic: int
    totalsize: int
    off_dt_struct: int
    off_dt_strings: int
    off_mem_rsvmap: int
    version: int
    last_comp_version: int
    boot_cpuid_phys: int
    size_dt_strings: int
    size_dt_struct: int


@dataclass
class FdtNode:
    name: str
    path: str
    props: Dict[str, bytes] = field(default_factory=dict)
    children: List["FdtNode"] = field(default_factory=list)
    parent: Optional["FdtNode"] = None

    def get_str(self, key: str) -> Optional[str]:
        raw = self.props.get(key)
        if raw is None:
            return None
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

    def get_strlist(self, key: str) -> List[str]:
        raw = self.props.get(key)
        return decode_strings(raw) if raw is not None else []

    def get_u32(self, key: str, default: Optional[int] = None) -> Optional[int]:
        raw = self.props.get(key)
        if raw is None or len(raw) < 4:
            return default
        return struct.unpack(">I", raw[:4])[0]

    def get_u32_list(self, key: str) -> List[int]:
        raw = self.props.get(key)
        return decode_u32_list(raw) if raw is not None else []

    def has(self, key: str) -> bool:
        return key in self.props

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def find_path(self, path: str) -> Optional["FdtNode"]:
        if path == "/" or path == "":
            return self
        parts = [p for p in path.split("/") if p]
        cur: Optional[FdtNode] = self
        for part in parts:
            nxt = None
            for c in cur.children:
                if c.name == part:
                    nxt = c
                    break
            if nxt is None:
                return None
            cur = nxt
        return cur

    def address_cells(self) -> int:
        # Per DT spec, default #address-cells is 2, #size-cells is 1
        return self.get_u32("#address-cells", 2)  # type: ignore[return-value]

    def size_cells(self) -> int:
        return self.get_u32("#size-cells", 1)  # type: ignore[return-value]

    def child_address_cells(self) -> int:
        return self.address_cells()

    def child_size_cells(self) -> int:
        return self.size_cells()

    def parse_reg(self, translate: bool = True) -> List[Tuple[int, int]]:
        raw = self.props.get("reg")
        if raw is None or self.parent is None:
            return []
        cells = decode_u32_list(raw)
        ac = self.parent.child_address_cells()
        sc = self.parent.child_size_cells()
        stride = ac + sc
        if stride == 0 or not cells:
            return []
        entries: List[Tuple[int, int]] = []
        for i in range(0, len(cells) - (len(cells) % stride), stride):
            addr = read_cells(cells, i, ac)
            size = read_cells(cells, i + ac, sc) if sc > 0 else 0
            if translate:
                addr = self.parent.translate_address(addr)
            entries.append((addr, size))
        return entries

    def translate_address(self, addr: int) -> int:
        cur: Optional[FdtNode] = self
        cur_addr = addr
        while cur is not None and cur.parent is not None:
            ranges_raw = cur.props.get("ranges")
            if ranges_raw is None:
                # No ranges property => non-translating boundary (e.g. SPMI/I2C/MDIO)
                return cur_addr
            if len(ranges_raw) == 0:
                # Empty ranges => 1:1 identity map
                cur = cur.parent
                continue
            cells = decode_u32_list(ranges_raw)
            cac = cur.child_address_cells()
            pac = cur.parent.child_address_cells()
            csc = cur.child_size_cells()
            stride = cac + pac + csc
            if stride == 0:
                return cur_addr
            mapped = False
            for i in range(0, len(cells) - (len(cells) % stride), stride):
                c_base = read_cells(cells, i, cac)
                p_base = read_cells(cells, i + cac, pac)
                length = read_cells(cells, i + cac + pac, csc) if csc > 0 else 0
                if c_base <= cur_addr < c_base + length:
                    cur_addr = p_base + (cur_addr - c_base)
                    mapped = True
                    break
            if not mapped:
                return cur_addr
            cur = cur.parent
        return cur_addr


def parse_header(data: bytes, offset: int) -> FdtHeader:
    vals = struct.unpack_from(">10I", data, offset)
    return FdtHeader(*vals)


def parse_fdt(blob: bytes) -> Tuple[FdtHeader, List[Tuple[int, int]], FdtNode]:
    hdr = parse_header(blob, 0)
    if hdr.magic != FDT_MAGIC:
        raise ValueError(f"Invalid FDT magic: {hdr.magic:#x}")

    rsvmap: List[Tuple[int, int]] = []
    pos = hdr.off_mem_rsvmap
    while pos + 16 <= len(blob):
        addr, size = struct.unpack_from(">QQ", blob, pos)
        pos += 16
        if addr == 0 and size == 0:
            break
        rsvmap.append((addr, size))

    strtab = blob[hdr.off_dt_strings : hdr.off_dt_strings + hdr.size_dt_strings]
    struct_end = hdr.off_dt_struct + hdr.size_dt_struct
    pos = hdr.off_dt_struct

    root: Optional[FdtNode] = None
    stack: List[FdtNode] = []

    while pos + 4 <= struct_end:
        token = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if token == FDT_BEGIN_NODE:
            name = cstring(blob, pos)
            pos = align4(pos + len(name.encode("utf-8")) + 1)
            if not stack:
                node = FdtNode(name="", path="/", parent=None)
                root = node
            else:
                parent = stack[-1]
                path = f"/{name}" if parent.path == "/" else f"{parent.path}/{name}"
                node = FdtNode(name=name, path=path, parent=parent)
                parent.children.append(node)
            stack.append(node)
        elif token == FDT_END_NODE:
            if stack:
                stack.pop()
        elif token == FDT_PROP:
            prop_len, name_off = struct.unpack_from(">II", blob, pos)
            pos += 8
            val = blob[pos : pos + prop_len]
            pos = align4(pos + prop_len)
            if stack:
                prop_name = cstring(strtab, name_off)
                stack[-1].props[prop_name] = val
        elif token == FDT_NOP:
            continue
        elif token == FDT_END:
            break
        else:
            raise ValueError(f"Unknown FDT token {token:#x} at offset {pos - 4:#x}")

    if root is None:
        raise ValueError("FDT contained no root node")
    return hdr, rsvmap, root


def split_concatenated_dtbs(data: bytes) -> List[Tuple[int, int, bytes]]:
    blobs: List[Tuple[int, int, bytes]] = []
    pos = 0
    total = len(data)
    while pos + 40 <= total:
        magic = struct.unpack_from(">I", data, pos)[0]
        if magic != FDT_MAGIC:
            next_magic = data.find(struct.pack(">I", FDT_MAGIC), pos + 4)
            if next_magic == -1:
                break
            pos = next_magic
            continue
        hdr = parse_header(data, pos)
        if hdr.totalsize < 40 or pos + hdr.totalsize > total:
            break
        blobs.append((pos, hdr.totalsize, data[pos : pos + hdr.totalsize]))
        pos += hdr.totalsize
    return blobs


def parse_dtbo_table(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    data = path.read_bytes()
    if len(data) < 32:
        return []
    magic, total_size, hdr_size, entry_size, entry_count, entries_off, page_size, version = struct.unpack_from(
        ">8I", data, 0
    )
    if magic != DT_TABLE_MAGIC:
        return []
    out: List[Dict[str, Any]] = []
    for i in range(entry_count):
        off = entries_off + i * entry_size
        dt_size, dt_off, dt_id, rev, *custom = struct.unpack_from(">8I", data, off)
        blob = data[dt_off : dt_off + dt_size]
        info: Dict[str, Any] = {
            "index": i,
            "offset": dt_off,
            "size": dt_size,
            "id": dt_id,
            "rev": rev,
            "custom": [f"{c:#x}" for c in custom],
        }
        try:
            _, _, root = parse_fdt(blob)
            info["model"] = root.get_str("model")
            info["compatible"] = root.get_strlist("compatible")
            info["qcom_board_id"] = root.get_u32_list("qcom,board-id")
            info["qcom_msm_id"] = root.get_u32_list("qcom,msm-id")
            info["qcom_pmic_id"] = root.get_u32_list("qcom,pmic-id")
            info["node"] = root
        except Exception as exc:
            info["error"] = str(exc)
        out.append(info)
    return out


def format_gic_interrupts(node: FdtNode) -> List[Dict[str, Any]]:
    raw = node.get_u32_list("interrupts")
    names = node.get_strlist("interrupt-names")
    if not raw:
        return []
    # Check if interrupts look like 3-cell GIC or 2-cell / other
    out: List[Dict[str, Any]] = []
    if len(raw) % 3 == 0:
        for i in range(0, len(raw), 3):
            itype, num, flags = raw[i], raw[i + 1], raw[i + 2]
            if itype == 0:
                kind = "SPI"
                hwirq = num + 32
            elif itype == 1:
                kind = "PPI"
                hwirq = num + 16
            else:
                kind = f"type{itype}"
                hwirq = num
            idx = i // 3
            entry: Dict[str, Any] = {
                "type": kind,
                "num": num,
                "hwirq": hwirq,
                "flags": f"{flags:#x}",
            }
            if idx < len(names):
                entry["name"] = names[idx]
            out.append(entry)
    else:
        entry = {"raw": [f"{v:#x}" for v in raw]}
        if names:
            entry["names"] = names
        out.append(entry)
    return out


def build_phandle_map(root: FdtNode) -> Dict[int, FdtNode]:
    mp: Dict[int, FdtNode] = {}
    for n in root.walk():
        ph = n.get_u32("phandle")
        if ph is not None:
            mp[ph] = n
    return mp


def summarize_node(node: FdtNode, phandles: Optional[Dict[int, FdtNode]] = None) -> Dict[str, Any]:
    regs = node.parse_reg(translate=True)
    raw_regs = node.parse_reg(translate=False)
    reg_names = node.get_strlist("reg-names")
    reg_list = []
    for i, (addr, size) in enumerate(regs):
        item: Dict[str, Any] = {
            "base": f"{addr:#010x}",
            "base_int": addr,
            "size": f"{size:#x}",
            "size_int": size,
        }
        if raw_regs[i][0] != addr:
            item["raw_base"] = f"{raw_regs[i][0]:#x}"
        if i < len(reg_names):
            item["name"] = reg_names[i]
        reg_list.append(item)

    d: Dict[str, Any] = {
        "name": node.name,
        "path": node.path,
        "compatible": node.get_strlist("compatible"),
        "status": node.get_str("status") or "okay",
    }
    if reg_list:
        d["reg"] = reg_list
    irqs = format_gic_interrupts(node)
    if irqs:
        d["interrupts"] = irqs
    if node.has("interrupts-extended"):
        raw_ie = node.get_u32_list("interrupts-extended")
        names = node.get_strlist("interrupt-names")
        d["interrupts_extended_raw"] = [f"{v:#x}" for v in raw_ie]
        if names:
            d["interrupt_names"] = names
    return d


def fmt_hex_list(vals: List[int]) -> str:
    return "[" + ", ".join(f"{v:#x}" for v in vals) + "]"


def extract_dt_map(root: FdtNode, dtb_index: int, dtb_meta: Dict[str, Any], all_dtbs: List[Dict[str, Any]], dtbo_info: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    phandles = build_phandle_map(root)

    result: Dict[str, Any] = {
        "target_dtb_index": dtb_index,
        "target_dtbo_index": TARGET_DTBO_INDEX,
        "dtb_meta": dtb_meta,
        "all_dtbs": all_dtbs,
        "root": {
            "model": root.get_str("model"),
            "compatible": root.get_strlist("compatible"),
            "qcom_msm_id": root.get_u32_list("qcom,msm-id"),
            "qcom_board_id": root.get_u32_list("qcom,board-id"),
            "qcom_msm_name": root.get_str("qcom,msm-name"),
            "qcom_pmic_name": root.get_str("qcom,pmic-name"),
        },
        "memory": [],
        "reserved_memory": [],
        "cpus": [],
        "psci": {},
        "gic": None,
        "timers": [],
        "uart_geni": [],
        "storage": [],
        "display": [],
        "gpu": [],
        "smmu": [],
        "trustzone": [],
        "buses": {
            "spmi_pmic": [],
            "geni_qupv3": [],
            "usb": [],
            "ipa_gsi": [],
        },
        "peripherals": {
            "touchscreen": [],
            "sensors": [],
            "audio": [],
            "wlan": [],
            "bluetooth": [],
            "clock_reset": [],
        },
        "chosen": {},
    }

    # Chosen
    chosen = root.find_path("/chosen")
    if chosen:
        result["chosen"] = {
            "props": sorted(chosen.props.keys()),
            "bootargs": chosen.get_str("bootargs"),
        }

    # Memory nodes
    for child in root.children:
        if child.name == "memory" or child.name.startswith("memory@"):
            result["memory"].append({
                "name": child.name,
                "device_type": child.get_str("device_type"),
                "reg": summarize_node(child).get("reg", []),
            })

    # Reserved memory
    res_mem = root.find_path("/reserved-memory")
    if res_mem:
        for child in res_mem.children:
            entry: Dict[str, Any] = {
                "name": child.name,
                "compatible": child.get_strlist("compatible"),
                "status": child.get_str("status") or "okay",
                "no_map": child.has("no-map"),
                "reusable": child.has("reusable"),
            }
            regs = child.parse_reg(translate=True)
            if regs:
                entry["reg"] = [
                    {
                        "base": f"{a:#010x}",
                        "base_int": a,
                        "size": f"{s:#x}",
                        "size_int": s,
                        "end": f"{a + s:#010x}",
                    }
                    for a, s in regs
                ]
            sz = child.get_u32_list("size")
            if sz:
                size_val = read_cells(sz, 0, len(sz))
                entry["dynamic_size"] = f"{size_val:#x}"
                entry["dynamic_size_int"] = size_val
            al = child.get_u32_list("alignment")
            if al:
                entry["alignment"] = f"{read_cells(al, 0, len(al)):#x}"
            ar = child.get_u32_list("alloc-ranges")
            if ar:
                ac = res_mem.child_address_cells()
                sc = res_mem.child_size_cells()
                ranges_out = []
                stride = ac + sc
                for i in range(0, len(ar) - (len(ar) % stride), stride):
                    base = read_cells(ar, i, ac)
                    ln = read_cells(ar, i + ac, sc)
                    ranges_out.append({"base": f"{base:#010x}", "size": f"{ln:#x}"})
                entry["alloc_ranges"] = ranges_out
            if child.has("linux,cma-default"):
                entry["cma_default"] = True
            result["reserved_memory"].append(entry)

    # CPUs
    cpus_node = root.find_path("/cpus")
    if cpus_node:
        for child in cpus_node.children:
            if child.name.startswith("cpu@"):
                regs = child.get_u32_list("reg")
                mpidr = read_cells(regs, 0, len(regs)) if regs else 0
                result["cpus"].append({
                    "name": child.name,
                    "mpidr": f"{mpidr:#x}",
                    "compatible": child.get_strlist("compatible"),
                    "enable_method": child.get_str("enable-method"),
                    "capacity_dmips_mhz": child.get_u32("capacity-dmips-mhz"),
                })

    # PSCI
    psci = root.find_path("/psci")
    if psci:
        result["psci"] = {
            "compatible": psci.get_strlist("compatible"),
            "method": psci.get_str("method"),
            "cpu_suspend": f"{psci.get_u32('cpu_suspend'):#x}" if psci.get_u32("cpu_suspend") is not None else None,
            "cpu_off": f"{psci.get_u32('cpu_off'):#x}" if psci.get_u32("cpu_off") is not None else None,
            "cpu_on": f"{psci.get_u32('cpu_on'):#x}" if psci.get_u32("cpu_on") is not None else None,
        }

    # Walk all nodes for subsystems
    for node in root.walk():
        compat = node.get_strlist("compatible")
        compat_joined = " ".join(compat).lower()
        name_l = node.name.lower()
        path_l = node.path.lower()

        if node.path.startswith("/reserved-memory") or node.path.startswith("/__"):
            continue

        # GIC
        if "arm,gic-v3" in compat_joined or "arm,cortex-a15-gic" in compat_joined:
            g = summarize_node(node, phandles)
            g["redistributor_regions"] = node.get_u32("#redistributor-regions")
            g["redistributor_stride"] = f"{node.get_u32('redistributor-stride'):#x}" if node.get_u32("redistributor-stride") is not None else None
            g["interrupt_controller"] = node.has("interrupt-controller")
            result["gic"] = g

        # Arch timer & QTimer
        if "arm,armv8-timer" in compat_joined or "arm,armv7-timer-mem" in compat_joined or "qcom,timer" in compat_joined:
            t = summarize_node(node, phandles)
            cf = node.get_u32("clock-frequency")
            if cf is not None:
                t["clock_frequency"] = cf
            result["timers"].append(t)

        # UART / GENI SE serial (includes qcom,msm-geni-console = ttyMSM0!)
        if any(k in compat_joined for k in ["qcom,msm-geni-serial", "qcom,msm-geni-console", "qcom,geni-debug-uart", "qcom,msm-uart"]) or "serial@" in name_l or "qup_uart@" in name_l:
            result["uart_geni"].append(summarize_node(node, phandles))

        # Storage (SDHCI)
        if any(k in compat_joined for k in ["qcom,sdhci-msm", "sdhci"]) or "sdhci" in name_l:
            result["storage"].append(summarize_node(node, phandles))

        # Display (MDSS / SDE / DSI / cont_splash / simple-fb)
        if any(k in compat_joined for k in ["qcom,sde-kms", "qcom,mdss", "qcom,dsi-ctrl", "qcom,dsi-phy", "qcom,msm-disp", "simple-framebuffer"]) or name_l.startswith(("qcom,mdss_mdp@", "qcom,mdss_dsi@", "mdss_")):
            if node.props.get("reg") or "sde-kms" in compat_joined:
                result["display"].append(summarize_node(node, phandles))

        # GPU (KGSL / Adreno / GMU)
        if any(k in compat_joined for k in ["qcom,kgsl", "qcom,gpu", "qcom,gmu", "qcom,adreno"]) or "kgsl" in name_l:
            if node.props.get("reg") or "kgsl-3d0" in compat_joined or "kgsl-hyp" in compat_joined or "kgsl-iommu" in compat_joined:
                result["gpu"].append(summarize_node(node, phandles))

        # SMMU
        if any(k in compat_joined for k in ["arm,smmu", "qcom,msm-smmu", "qcom,qsmmu", "qcom,cam_smmu", "qcom,smmu"]) or "smmu" in name_l:
            if node.props.get("reg") or (node.parent and node.parent.name == "soc"):
                result["smmu"].append(summarize_node(node, phandles))

        # TrustZone / QSEECOM / SCM / tz-log / qce / smcinvoke / eud / pil-tz
        if any(k in compat_joined for k in ["qcom,qseecom", "qcom,tz-log", "qcom,scm", "qcom,smcinvoke", "qcom,qce", "qcom,qcrypto", "qcom,qsee-ipc", "qcom,msm-eud", "qcom,pil-tz-generic"]) or any(k in name_l for k in ["qseecom", "tz-log", "qce@", "qcrypto"]):
            result["trustzone"].append(summarize_node(node, phandles))

        # SPMI / PMIC
        if "qcom,spmi-pmic-arb" in compat_joined or ("qcom,spmi-pmic" in compat_joined and node.parent and "spmi" in node.parent.name):
            result["buses"]["spmi_pmic"].append(summarize_node(node, phandles))

        # GENI QUPv3 wrapper + I2C/SPI controllers
        if any(k in compat_joined for k in ["qcom,qupv3-geni-se", "qcom,geni-se-qup", "qcom,i2c-geni", "qcom,spi-geni"]):
            result["buses"]["geni_qupv3"].append(summarize_node(node, phandles))

        # USB (dwc3 / dwc-usb3-msm / hsusb / ssusb / qusb2phy)
        if any(k in compat_joined for k in ["qcom,dwc3", "qcom,dwc-usb3-msm", "snps,dwc3", "qcom,usb-hs", "qcom,msm-usb", "qcom,usb-ssphy", "qcom,usb-hsphy", "qcom,qusb2phy"]) or "dwc3" in name_l or "ssusb@" in name_l:
            result["buses"]["usb"].append(summarize_node(node, phandles))

        # IPA / GSI
        if any(k in compat_joined for k in ["qcom,ipa", "qcom,gsi", "qcom,rmnet-ipa"]) or name_l.startswith(("qcom,ipa@", "ipa@")):
            result["buses"]["ipa_gsi"].append(summarize_node(node, phandles))

        # Touchscreen
        if any(k in compat_joined for k in ["goodix", "novatek", "nvt", "focaltech", "fts", "synaptics", "atmel", "ilitek", "touch"]) or any(k in name_l for k in ["goodix", "novatek", "focaltech", "touch"]):
            result["peripherals"]["touchscreen"].append(summarize_node(node, phandles))

        # Sensors / SSC / ADSP sensors (exclude pinctrl states & thermal)
        if (any(k in compat_joined for k in ["qcom,ssc", "qcom,sensors", "sensor"]) or "ssc-sensors" in name_l) and not any(x in name_l for x in ["thermal", "temp", "_active", "_suspend", "_sleep"]):
            result["peripherals"]["sensors"].append(summarize_node(node, phandles))

        # Audio
        if any(k in compat_joined for k in ["qcom,bolero", "qcom,wcd937", "qcom,wcd934", "qcom,wcd-dsp", "qcom,apr", "qcom,adsp", "qcom,q6", "qcom,soundwire", "qcom,swr", "qcom,trinket-asoc", "max98937", "wsa881", "qcom,msm-audio-"]) or any(k in name_l for k in ["bolero", "qcom,msm-audio", "qcom,adsp-loader"]):
            if not any(x in name_l for x in ["_active", "_sleep", "_suspend"]):
                result["peripherals"]["audio"].append(summarize_node(node, phandles))

        # Bluetooth (check before WLAN so wcn3990/btfmslim is classified cleanly)
        if any(k in compat_joined for k in ["qcom,btfmslim", "qcom,bluetooth", "qcom,bt-"]):
            result["peripherals"]["bluetooth"].append(summarize_node(node, phandles))
        # WLAN / ICNSS / CNSS
        elif any(k in compat_joined for k in ["qcom,icnss", "qcom,cnss", "qcom,wlan", "qcom,ipa-smmu-wlan"]) or name_l.startswith(("qcom,icnss@", "qcom,cnss@")):
            result["peripherals"]["wlan"].append(summarize_node(node, phandles))

        # Clocks (GCC / DISPCC / GPUCC / CAMCC), TLMM pinctrl, SMEM, IMEM, PS_HOLD, WDT, APCS, TSENS, QFPROM
        if any(k in compat_joined for k in ["qcom,gcc-trinket", "qcom,gpucc-trinket", "qcom,dispcc-trinket", "qcom,camcc-trinket", "qcom,trinket-pinctrl", "qcom,smem", "qcom,tcsr-mutex", "qcom,rpmcc", "qcom,glink-rpm", "qcom,msm-imem", "qcom,pshold", "qcom,msm-watchdog", "qcom,trinket-apcs-hmss-global", "qcom,sm6150-tsens", "qcom,qfprom"]):
            result["peripherals"]["clock_reset"].append(summarize_node(node, phandles))

    # Extract DTBO index 14 overlay summary (if available)
    if dtbo_info and "node" in dtbo_info:
        ov_root: FdtNode = dtbo_info["node"]
        ov_summary: Dict[str, Any] = {
            "index": dtbo_info["index"],
            "offset": f"{dtbo_info['offset']:#x}",
            "size": dtbo_info["size"],
            "id": f"{dtbo_info['id']:#x}",
            "rev": f"{dtbo_info['rev']:#x}",
            "model": dtbo_info.get("model"),
            "compatible": dtbo_info.get("compatible"),
            "qcom_board_id": dtbo_info.get("qcom_board_id"),
            "qcom_msm_id": dtbo_info.get("qcom_msm_id"),
            "interesting_nodes": [],
        }
        keywords = ("goodix", "nvt", "novatek", "focaltech", "fts", "touch", "panel", "dsi", "wcd", "bolero", "max989", "aw88", "audio", "sensor", "fp", "fpc", "goodix_fp", "silead", "nfc", "pn55", "vibrator", "aw86", "ir", "spi", "i2c", "wlan", "icnss", "sdhci", "battery", "charger", "pmi632", "pm6125")
        for n in ov_root.walk():
            c_str = " ".join(n.get_strlist("compatible")).lower()
            n_l = n.name.lower()
            if n.name == "__overlay__" or n.name == "__fixups__" or n.name == "__local_fixups__":
                continue
            if any(k in c_str or k in n_l for k in keywords) and (c_str or n.props.get("reg")):
                ov_summary["interesting_nodes"].append({
                    "path": n.path,
                    "name": n.name,
                    "compatible": n.get_strlist("compatible"),
                    "reg": [f"{v:#x}" for v in n.get_u32_list("reg")],
                    "status": n.get_str("status") or "okay",
                })
        result["dtbo_overlay"] = ov_summary

    return result


def fmt_reg_cell(regs: List[Dict[str, Any]]) -> str:
    if not regs:
        return "—"
    parts = []
    for r in regs:
        label = f"{r['name']}: " if "name" in r else ""
        parts.append(f"{label}`{r['base']}` (`{r['size']}`)")
    return ", ".join(parts)


def fmt_irq_cell(irqs: List[Dict[str, Any]]) -> str:
    if not irqs:
        return "—"
    parts = []
    for q in irqs[:8]:
        if "hwirq" in q:
            nm = f"{q['name']}=" if "name" in q else ""
            parts.append(f"{nm}{q['type']} {q['num']} (hwirq {q['hwirq']}, flags {q['flags']})")
        else:
            parts.append(f"raw {q.get('raw')}")
    if len(irqs) > 8:
        parts.append(f"… (+{len(irqs) - 8})")
    return "; ".join(parts)


def render_markdown(data: Dict[str, Any], dtb_path: Path) -> str:
    lines: List[str] = []
    lines.append("# Redmi Note 8 (`ginkgo` / Qualcomm SM6125 `trinket`) — Device Tree Hardware Map")
    lines.append("")
    lines.append(f"> Auto-generated by [`tools/re/parse_dtb.py`](../../../tools/re/parse_dtb.py) from `{dtb_path}`.")
    lines.append(f"> Target DTB index: **`{data['target_dtb_index']}`** (`ro.boot.dtb_idx=8`), DTBO index: **`{data['target_dtbo_index']}`** (`ro.boot.dtbo_idx=14`).")
    lines.append("> Machine-readable JSON: [`tools/re/ginkgo_dt_map.json`](../../../tools/re/ginkgo_dt_map.json).")
    lines.append("")

    # All embedded DTBs
    lines.append("## 1. Embedded DTBs in `stock_boot/dtb`")
    lines.append("")
    lines.append(f"Total embedded FDT blobs: **{len(data['all_dtbs'])}**")
    lines.append("")
    lines.append("| Index | Offset | Size | Model | Compatible | `qcom,msm-id` | `qcom,board-id` |")
    lines.append("|---:|---:|---:|---|---|---|---|")
    for b in data["all_dtbs"]:
        mark = " **" if b["index"] == data["target_dtb_index"] else ""
        mark_end = "**" if b["index"] == data["target_dtb_index"] else ""
        compat = ", ".join(b.get("compatible", []))
        msm_id = fmt_hex_list(b.get("qcom_msm_id", []))
        brd_id = fmt_hex_list(b.get("qcom_board_id", []))
        lines.append(
            f"| {mark}{b['index']}{mark_end} | `{b['offset']:#x}` | `{b['size']:,}` B | {b.get('model') or '—'} | `{compat}` | `{msm_id}` | `{brd_id}` |"
        )
    lines.append("")

    # Selected DTB root info
    r = data["root"]
    lines.append(f"## 2. Selected Base DTB (index `{data['target_dtb_index']}`)")
    lines.append("")
    lines.append(f"- **Model**: `{r.get('model')}`")
    lines.append(f"- **Compatible**: `{', '.join(r.get('compatible', []))}`")
    lines.append(f"- **qcom,msm-id**: `{fmt_hex_list(r.get('qcom_msm_id', []))}`")
    lines.append(f"- **qcom,board-id**: `{fmt_hex_list(r.get('qcom_board_id', []))}`")
    lines.append(f"- **qcom,msm-name**: `{r.get('qcom_msm_name')}`")
    lines.append(f"- **qcom,pmic-name**: `{r.get('qcom_pmic_name')}`")
    lines.append(f"- **FDT header**: offset `{data['dtb_meta']['offset']:#x}`, size `{data['dtb_meta']['size']:,}` B, version `{data['dtb_meta']['version']}`")
    if data["chosen"].get("props"):
        lines.append(f"- **`/chosen` props**: `{', '.join(data['chosen']['props'])}`")
    if data["chosen"].get("bootargs"):
        lines.append(f"- **`/chosen/bootargs`**: `{data['chosen']['bootargs']}`")
    lines.append("")

    # Memory
    lines.append("## 3. System Memory (`/memory`)")
    lines.append("")
    lines.append("| Node | `device_type` | `reg` (base, size) |")
    lines.append("|---|---|---|")
    for m in data["memory"]:
        lines.append(f"| `{m['name']}` | `{m.get('device_type') or '—'}` | {fmt_reg_cell(m.get('reg', []))} |")
    lines.append("")

    # Reserved memory
    lines.append("## 4. Reserved Memory (`/reserved-memory/*`)")
    lines.append("")
    lines.append("| Node | Base | Size | End | Flags | Compatible |")
    lines.append("|---|---:|---:|---:|---|---|")
    for rm in data["reserved_memory"]:
        flags = []
        if rm.get("no_map"):
            flags.append("no-map")
        if rm.get("reusable"):
            flags.append("reusable")
        if rm.get("cma_default"):
            flags.append("cma-default")
        if rm.get("status") != "okay":
            flags.append(f"status={rm['status']}")
        flag_s = ", ".join(flags) or "—"
        compat_s = ", ".join(rm.get("compatible", [])) or "—"
        if rm.get("reg"):
            for rg in rm["reg"]:
                lines.append(f"| `{rm['name']}` | `{rg['base']}` | `{rg['size']}` | `{rg['end']}` | {flag_s} | `{compat_s}` |")
        elif rm.get("dynamic_size"):
            ar_s = ""
            if rm.get("alloc_ranges"):
                ar_s = " alloc=" + ", ".join(f"{x['base']}+{x['size']}" for x in rm["alloc_ranges"])
            al_s = f" align={rm['alignment']}" if rm.get("alignment") else ""
            lines.append(f"| `{rm['name']}` | *(dynamic{ar_s}{al_s})* | `{rm['dynamic_size']}` | — | {flag_s} | `{compat_s}` |")
        else:
            lines.append(f"| `{rm['name']}` | — | — | — | {flag_s} | `{compat_s}` |")
    lines.append("")

    # CPUs & PSCI
    lines.append("## 5. CPU Topology & PSCI")
    lines.append("")
    lines.append("| CPU | MPIDR | Compatible | `enable-method` | Capacity DMIPS/MHz |")
    lines.append("|---|---:|---|---|---:|")
    for c in data["cpus"]:
        lines.append(
            f"| `{c['name']}` | `{c['mpidr']}` | `{', '.join(c['compatible'])}` | `{c.get('enable_method')}` | `{c.get('capacity_dmips_mhz')}` |"
        )
    lines.append("")
    p = data["psci"]
    lines.append(f"- **PSCI**: compatible=`{', '.join(p.get('compatible', []))}`, method=`{p.get('method')}`, cpu_suspend=`{p.get('cpu_suspend')}`, cpu_off=`{p.get('cpu_off')}`, cpu_on=`{p.get('cpu_on')}`")
    lines.append("")

    # GIC & Timers
    lines.append("## 6. Interrupt Controller (GICv3) & Timers")
    lines.append("")
    if data["gic"]:
        g = data["gic"]
        lines.append(f"- **GIC**: `{g['path']}` (`{', '.join(g['compatible'])}`)")
        lines.append(f"  - Regions: {fmt_reg_cell(g.get('reg', []))}")
        lines.append(f"  - Redistributor regions: `{g.get('redistributor_regions')}`, stride: `{g.get('redistributor_stride')}`")
        lines.append(f"  - Interrupts: {fmt_irq_cell(g.get('interrupts', []))}")
    lines.append("")
    lines.append("| Timer Node | Compatible | Regions | IRQs | `clock-frequency` |")
    lines.append("|---|---|---|---|---:|")
    for t in data["timers"]:
        lines.append(
            f"| `{t['name']}` | `{', '.join(t['compatible'])}` | {fmt_reg_cell(t.get('reg', []))} | {fmt_irq_cell(t.get('interrupts', []))} | `{t.get('clock_frequency') or '—'}` |"
        )
    lines.append("")

    def add_section(title: str, items: List[Dict[str, Any]]):
        lines.append(f"## {title}")
        lines.append("")
        if not items:
            lines.append("*(No matching nodes in base DTB.)*")
            lines.append("")
            return
        lines.append("| Node | Status | Compatible | Physical `reg` | Interrupts |")
        lines.append("|---|---|---|---|---|")
        for it in items:
            irq_s = fmt_irq_cell(it.get("interrupts", []))
            if irq_s == "—" and it.get("interrupts_extended_raw"):
                irq_s = "ext: `" + ", ".join(it["interrupts_extended_raw"][:8]) + "`"
            lines.append(
                f"| `{it['name']}` | `{it['status']}` | `{', '.join(it.get('compatible', []))}` | {fmt_reg_cell(it.get('reg', []))} | {irq_s} |"
            )
        lines.append("")

    add_section("7. UART / GENI Serial (`ttyMSM0`)", data["uart_geni"])
    add_section("8. Storage (SDHCI / eMMC)", data["storage"])
    add_section("9. Display (MDSS / SDE / DSI)", data["display"])
    add_section("10. GPU (Adreno 610 / KGSL / GMU)", data["gpu"])
    add_section("11. SMMU / IOMMU", data["smmu"])
    add_section("12. TrustZone / QSEECOM / SCM / TZ-Log / Crypto", data["trustzone"])
    add_section("13. Bus: SPMI / PMIC (`pm6125` / `pmi632`)", data["buses"]["spmi_pmic"])
    add_section("14. Bus: GENI QUPv3 / I2C / SPI", data["buses"]["geni_qupv3"])
    add_section("15. Bus: USB (`dwc3` / PHYs)", data["buses"]["usb"])
    add_section("16. Bus: IPA / GSI", data["buses"]["ipa_gsi"])
    add_section("17. Core Clocks, TLMM Pinctrl, SMEM, APCS, IPCC", data["peripherals"]["clock_reset"])
    add_section("18. Peripherals: Touchscreen", data["peripherals"]["touchscreen"])
    add_section("19. Peripherals: Sensors", data["peripherals"]["sensors"])
    add_section("20. Peripherals: Audio / ADSP", data["peripherals"]["audio"])
    add_section("21. Peripherals: WLAN", data["peripherals"]["wlan"])
    add_section("22. Peripherals: Bluetooth", data["peripherals"]["bluetooth"])

    if "dtbo_overlay" in data:
        ov = data["dtbo_overlay"]
        lines.append(f"## 23. DTBO Overlay Summary (index `{ov['index']}`, `ro.boot.dtbo_idx=14`)")
        lines.append("")
        lines.append(f"- **Model**: `{ov.get('model')}`")
        lines.append(f"- **Compatible**: `{', '.join(ov.get('compatible', []))}`")
        lines.append(f"- **Offset / Size**: `{ov['offset']}` / `{ov['size']:,}` B, id=`{ov['id']}`, rev=`{ov['rev']}`")
        lines.append(f"- **qcom,msm-id**: `{fmt_hex_list(ov.get('qcom_msm_id', []))}`")
        lines.append(f"- **qcom,board-id**: `{fmt_hex_list(ov.get('qcom_board_id', []))}`")
        lines.append("")
        lines.append("| Overlay Node | Status | Compatible | Raw `reg` |")
        lines.append("|---|---|---|---|")
        for n in ov["interesting_nodes"]:
            reg_s = ", ".join(n["reg"]) if n["reg"] else "—"
            lines.append(f"| `{n['path']}` | `{n['status']}` | `{', '.join(n['compatible'])}` | `{reg_s}` |")
        lines.append("")

    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Parse Qualcomm SM6125/ginkgo stock DTB")
    ap.add_argument("--dtb", type=Path, default=DEFAULT_DTB_PATH, help="Path to concatenated dtb file")
    ap.add_argument("--dtbo", type=Path, default=DEFAULT_DTBO_PATH, help="Path to dtbo.img (optional)")
    ap.add_argument("--index", type=int, default=TARGET_DTB_INDEX, help="DTB index to extract in detail (default: 8)")
    ap.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT, help="JSON output path")
    ap.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT, help="Markdown output path")
    args = ap.parse_args()

    if not args.dtb.exists():
        print(f"ERROR: DTB file not found: {args.dtb}", file=sys.stderr)
        return 1

    raw = args.dtb.read_bytes()
    blobs = split_concatenated_dtbs(raw)
    if not blobs:
        print(f"ERROR: No FDT blobs found in {args.dtb}", file=sys.stderr)
        return 1

    all_dtbs: List[Dict[str, Any]] = []
    parsed_roots: List[Tuple[FdtHeader, FdtNode]] = []
    for idx, (off, size, blob) in enumerate(blobs):
        hdr, _, root = parse_fdt(blob)
        parsed_roots.append((hdr, root))
        all_dtbs.append({
            "index": idx,
            "offset": off,
            "size": size,
            "version": hdr.version,
            "model": root.get_str("model"),
            "compatible": root.get_strlist("compatible"),
            "qcom_msm_id": root.get_u32_list("qcom,msm-id"),
            "qcom_board_id": root.get_u32_list("qcom,board-id"),
        })

    if args.index < 0 or args.index >= len(parsed_roots):
        print(f"ERROR: Requested DTB index {args.index} out of range (0..{len(parsed_roots)-1})", file=sys.stderr)
        return 1

    hdr, root = parsed_roots[args.index]
    dtbo_info = None
    if args.dtbo and args.dtbo.exists():
        dtbos = parse_dtbo_table(args.dtbo)
        if TARGET_DTBO_INDEX < len(dtbos):
            dtbo_info = dtbos[TARGET_DTBO_INDEX]

    data = extract_dt_map(root, args.index, all_dtbs[args.index], all_dtbs, dtbo_info)

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    args.md_out.write_text(render_markdown(data, args.dtb), encoding="utf-8")

    print(f"Parsed {len(blobs)} embedded DTBs from {args.dtb}")
    for b in all_dtbs:
        marker = " <-- TARGET" if b["index"] == args.index else ""
        print(
            f"  [{b['index']:2d}] off={b['offset']:#08x} size={b['size']:7d} "
            f"model={b['model']!r} msm-id={fmt_hex_list(b['qcom_msm_id'])} "
            f"board-id={fmt_hex_list(b['qcom_board_id'])}{marker}"
        )
    print(f"Wrote JSON: {args.json_out}")
    print(f"Wrote MD:   {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
