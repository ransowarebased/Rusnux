"""Exercise the production Rust DT matcher on synthetic DTBs and optional local vendor files."""
import argparse
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/re"))
import parse_dtb as dt


def cells(*values):
    return struct.pack(f">{len(values)}I", *values)


def strings(*values):
    return b"".join(s.encode() + b"\0" for s in values)


def encode(root):
    """Serialize only the property tree for tests. No vendor file is modified."""
    names, body = bytearray(), bytearray()

    def append(data):
        body.extend(data)
        body.extend(bytes(-len(body) % 4))

    def write(node):
        append(cells(1) + strings(node.name))
        for key, data in node.props.items():
            append(cells(3, len(data), len(names)) + data)
            names.extend(strings(key))
        for child in node.children:
            write(child)
        append(cells(2))

    write(root)
    append(cells(9))
    header = cells(dt.FDT_MAGIC, 56 + len(body) + len(names), 56, 56 + len(body),
                   40, 17, 16, 0, len(names), len(body))
    return header + bytes(16) + body + names


def node(name, compatible=None, **props):
    if compatible:
        props["compatible"] = strings(compatible)
    return dt.FdtNode(name, "", props)


def fixture():
    bus = {"#address-cells": cells(1), "#size-cells": cells(1)}
    root = node("", **bus, **{"interrupt-parent": cells(8)})
    root.props["compatible"] = strings("xiaomi,ginkgo", "qcom,sm6125")
    soc = node("soc", ranges=cells(0, 0x10000000, 0x10000000), **bus)
    mem = node("reserved-memory", ranges=b"", **bus)
    cpus = node("cpus", **{"#address-cells": cells(1), "#size-cells": cells(0)})
    cpus.children = [node(f"cpu@{i}", device_type=strings("cpu"), reg=cells(i),
                          **{"enable-method": strings("psci")}) for i in (0, 5)]
    mem.children = [node("ramoops@a", "ramoops", reg=cells(0x51000000, 0x10000)),
                    node("cont_splash_region@b", reg=cells(0x52000000, 0x1000000)),
                    node("qseecom_region@c", reg=cells(0x54000000, 0x400000), **{"no-map": b""})]
    root.children = [node("memory", reg=cells(0x50000000, 0x20000000)), mem, soc, cpus]
    # Two levels of non-identity ranges, consumers before suppliers, reversed arrays.
    bridge = node("bridge", ranges=cells(0, 0x6000000, 0x100000), **bus)
    card = node("mmc", "qcom,sdhci-msm-v5", **{
        "reg": cells(0x9000, 4096, 0x4000, 4096), "reg-names": strings("cqhci", "hc"),
        "interrupts": cells(0, 58, 4, 0, 77, 4), "interrupt-names": strings("pwr_irq", "hc_irq"),
        "clocks": cells(6, 5, 6, 9), "clock-names": strings("core", "iface"),
        "bus-width": cells(8), "non-removable": b""})
    bridge.children = [card]
    soc.children = [
        bridge,
        node("gic", "arm,gic-v3", phandle=cells(8),
             reg=cells(0x10000, 65536, 0x100000, 0x100000),
             **{"#interrupt-cells": cells(3), "interrupt-controller": b""}),
        node("spmi", "qcom,spmi-pmic-arb",
             reg=cells(0x400000, 0x1100, 0x1000000, 0x2000000,
                       0x3000000, 0x100000, 0x3400000, 0x10000, 0x3500000, 0x26000),
             **{"reg-names": strings("core", "chnls", "obsrvr", "intr", "cnfg"), "qcom,ee": cells(0)}),
        node("gcc", "qcom,gcc-sm6125", reg=cells(0x500000, 0x100000), phandle=cells(6),
             **{"#clock-cells": cells(1)}),
    ]
    return root


def run(exe, folder, stock):
    count = 0

    def verify(blob, *expected, reject=False, absent=()):
        nonlocal count
        path = folder / "sample.dtb"
        path.write_bytes(blob)
        result = subprocess.run([exe, path], capture_output=True, text=True)
        lines = result.stdout.splitlines()
        if reject:
            if result.returncode != 1 or "unsupported tree" not in result.stderr:
                raise AssertionError(result)
        elif result.returncode or not all(e in lines for e in expected) or any(e in lines for e in absent):
            raise AssertionError((expected, absent, result))
        count += 1

    root = fixture()
    verify(encode(root), "ram=0x50000000 size=0x20000000", "reserved=3",
           "trinket/ginkgo gic=0x10010000/0x10100000 stride=0x20000 cpus=[0, 5]",
           "spmi=0x10400000/0x11000000/0x13000000/0x13500000",
           "emmc=0x16004000 cmdq=0x16009000 irq=77", "io=0x16004000 size=0x1000",
           "io=0x16009000 size=0x1000", "mmio=9 buffers=2")
    for path, key, value in [
        ("/soc/bridge/mmc", "status", strings("disabled")),
        ("/soc/bridge", "status", strings("disabled")),
        ("/soc/bridge", "ranges", cells(0, 0x6000000, 0x9800)),
        ("/soc/bridge", "ranges", None),
        ("/soc/bridge/mmc", "reg", cells(0x9000, 4, 0x4000, 4096)),
        ("/soc/bridge/mmc", "reg", cells(0x4000, 4096, 0x4000, 4096)),
        ("/soc/bridge/mmc", "reg", cells(0x9000, 4096, 0x4000)),
        ("/soc/bridge/mmc", "non-removable", None),
        ("/soc/bridge/mmc", "interrupt-parent", cells(99)),
        ("/soc/bridge/mmc", "interrupts", cells(0, 58, 4, 1, 7, 4)),
        ("/soc/bridge/mmc", "clocks", cells(5, 1, 5, 2)),
        ("/soc/gcc", "status", strings("disabled")),
    ]:
        tree = fixture()
        props = tree.find_path(path).props
        if value is None:
            del props[key]
        else:
            props[key] = value
        verify(encode(tree), "emmc=disabled", absent=("io=0x16004000 size=0x1000",))
    for interrupts, expected in [
        (cells(1, 1, 4, 1, 2, 4, 1, 3, 4), "Some((19, 18))"),
        (cells(1, 1, 4, 1, 2, 4, 1, 2, 4), "None"),
        (cells(1, 1, 4, 1, 2, 4, 0, 3, 4), "None"),
        (cells(1, 1, 4, 1, 2, 4, 1, 16, 4), "None"),
        (cells(1, 1, 4, 1, 2, 4, 1, 3), "None"),
    ]:
        tree = fixture()
        tree.find_path("/soc").children.append(node("timer", "arm,armv8-timer", interrupts=interrupts))
        verify(encode(tree), f"timer_ppis={expected}")
    conflict = fixture()
    conflict.find_path("/soc/gcc").props["reg"] = cells(0x100000, 0x100000)
    verify(encode(conflict), reject=True)
    for path in ("/soc/spmi", "/soc/gic", "/soc"):
        tree = fixture()
        tree.find_path(path).props["status"] = strings("disabled")
        verify(encode(tree), reject=True)
    root.find_path("/cpus/cpu@5").props["status"] = strings("disabled")
    root.find_path("/reserved-memory/ramoops@a").props["status"] = strings("disabled")
    verify(encode(root), "reserved=2", "mmio=9 buffers=1",
           "trinket/ginkgo gic=0x10010000/0x10100000 stride=0x20000 cpus=[0]")
    print(f"{count} synthetic DTB cases passed")
    if not stock:
        return

    data = (stock / "work/stock_boot/dtb").read_bytes()
    blob = dt.split_concatenated_dtbs(data)[8][2]
    verify(blob, "timer_ppis=Some((19, 18))", "emmc=disabled", "mmio=17 buffers=2",
           "sde=0x5e00000 top=0x1000 ctl0=0x2000 sspp=[5000, 25000, 27000] vig=0x1 "
           "intf=[6b000, 6b800] dsi=0x2",
           "gpu=0x5900000 smmu=0x59a0000 gpucc=0x5990000",
           "usb=0x4e00000 irq=255 phy=0x1613000 clamp=0x3cb250",
           "watchdog=0xf017000 size=0x1000", "pshold=0x440b000 size=0x4")
    tree = dt.parse_fdt(blob)[2]
    overlay = dt.parse_dtbo_table(stock / "stockfirmware/images/dtbo.img")[14]["node"]
    # Reproduce just the SDCC1 status change from the vendor overlay.
    path = tree.find_path("/__symbols__").get_str("sdhc_1")
    fragment = overlay.find_path("/__fixups__").get_str("sdhc_1").split(":")[0]
    tree.find_path(path).props["status"] = overlay.find_path(fragment + "/__overlay__").props["status"]
    verify(encode(tree), "emmc=0x4744000 cmdq=0x4745000 irq=348", "mmio=19 buffers=2")
    tree.find_path(path).props["interrupts"] = cells(0, 423, 4, 0, 352, 0)
    tree.find_path("/soc").props["ranges"] = cells(0, 1, 0, 0xffffffff)
    verify(encode(tree), "emmc=0x104744000 cmdq=0x104745000 irq=423",
           "io=0x104745000 size=0x1000", "gcc=0x101400000 size=0x1f0000",
           "qce=0x101b20000 bam=0x101b04000 irq=247",
           "uart=0x104a90000 size=0x4000", "watchdog=0x10f017000 size=0x1000",
           "pshold=0x10440b000 size=0x4", "usb=0x104e00000 irq=255 phy=0x101613000 clamp=0x1003cb250",
           "spmi=0x101c40000/0x101e00000/0x103e00000/0x101c0a000",
           "trinket/ginkgo gic=0x10f200000/0x10f300000 stride=0x20000 cpus=[0, 1, 2, 3, 100, 101, 102, 103]")
    print("Stock DTB, SDCC1 overlay status and relocated 64-bit bus passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--stock", type=Path, help="Local redminote8 device folder")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.exe.resolve(), Path(tmp), args.stock)
