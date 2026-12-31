#!/usr/bin/env bash
# Boot out/rusnux.Image in QEMU virt and verify EL0 selftests and recovery checks.
set -euo pipefail

TIMEOUT_SECONDS=15
MEMORY="512M"
CPU="cortex-a53"
GIC_VERSION="both"
INITRD=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --timeout)
            TIMEOUT_SECONDS="${2:?--timeout requires seconds}"
            shift 2
            ;;
        --memory)
            MEMORY="${2:?--memory requires a size}"
            shift 2
            ;;
        --cpu)
            CPU="${2:?--cpu requires a CPU model}"
            shift 2
            ;;
        --gic)
            GIC_VERSION="${2:?--gic requires 2, 3, or both}"
            shift 2
            ;;
        --initrd)
            INITRD="${2:?--initrd requires a path}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--gic 2|3|both] [--timeout SEC] [--memory SIZE] [--cpu CPU] [--initrd PATH]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

case "$GIC_VERSION" in
    2|3|both) ;;
    *)
        echo "Invalid --gic value: $GIC_VERSION" >&2
        exit 2
        ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU_SYSTEM_AARCH64:-$(command -v qemu-system-aarch64 || true)}"
if [[ -z "$QEMU" ]]; then
    echo "qemu-system-aarch64 not found. Set QEMU_SYSTEM_AARCH64 or add QEMU to PATH." >&2
    exit 1
fi

IMAGE="${REPO_ROOT}/out/rusnux.Image"
LOG_OUT="${REPO_ROOT}/out/qemu-boot.log"

if [[ ! -f "$IMAGE" ]]; then
    echo "Image not found: ${IMAGE}. Run scripts/build.sh first." >&2
    exit 1
fi

if [[ -z "$INITRD" ]]; then
    RUSNUX_OS_ROOT="$(cd "${REPO_ROOT}/.." && pwd)/Rusnux OS"
    SMOKE_PACKER="${RUSNUX_OS_ROOT}/scripts/pack-init-smoke.py"
    INITRD="${RUSNUX_OS_ROOT}/out/init-smoke.cpio"
    if [[ ! -f "$SMOKE_PACKER" ]]; then
        echo "Rusnux OS init-smoke packer not found: ${SMOKE_PACKER}. Pass --initrd PATH." >&2
        exit 1
    fi
    python3 "$SMOKE_PACKER"
fi

if [[ "$GIC_VERSION" == "both" ]]; then
    GICS=(2 3)
else
    GICS=("$GIC_VERSION")
fi

: > "$LOG_OUT"
for ver in "${GICS[@]}"; do
    if [[ "$ver" == "3" ]]; then
        MACHINE="virt,gic-version=3"
    else
        MACHINE="virt"
    fi
    echo "=== Booting rusnux in QEMU ${MACHINE} (${CPU}, ${MEMORY}) ==="
    TMP_LOG="$(mktemp)"
    if ! timeout "$TIMEOUT_SECONDS" "$QEMU" \
        -M "$MACHINE" \
        -cpu "$CPU" \
        -m "$MEMORY" \
        -nographic \
        -no-reboot \
        -nic none \
        -kernel "$IMAGE" \
        -initrd "$INITRD" \
        -append "rusnux.el0-probe=1" > "$TMP_LOG" 2>&1; then
        cat "$TMP_LOG"
        rm -f "$TMP_LOG"
        echo "QEMU (${MACHINE}) failed or timed out after ${TIMEOUT_SECONDS}s." >&2
        exit 1
    fi
    echo "=== ${MACHINE} ===" >> "$LOG_OUT"
    cat "$TMP_LOG" >> "$LOG_OUT"
    echo "--- SERIAL OUTPUT (${MACHINE}) ---"
    cat "$TMP_LOG"

    python3 - "$TMP_LOG" "$ver" "$MACHINE" <<'PY'
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(errors="replace")
ver, machine = sys.argv[2], sys.argv[3]
if not re.search(r"Rusnux v0\.1\.0", text):
    raise SystemExit(f"Boot banner missing from QEMU ({machine}) serial output!")
if ver == "3":
    if "GICv3=" not in text:
        raise SystemExit(f"GICv3 was not detected under {machine}!")
    for required in ("virtual PPI=27 ticks=2 verified=true", "EL0 SYS_EXIT verified", "EL0 timeout verified"):
        if required not in text:
            raise SystemExit(f"Missing timer or EL0 recovery test result: {required}")
elif ver == "2" and "GICv2=" not in text:
    raise SystemExit(f"GICv2 was not detected under {machine}!")
for required in ("[EL0] uname.sysname: Rusnux", "[EL0] ALL SYSCALL CHECKS PASSED!"):
    if required not in text:
        raise SystemExit(f"Missing Rusnux EL0 identity or syscall test result ({machine}): {required}")
if re.search(r"(?m)(drv-test\S*|phase[0-9]+-test):[^\r\n]*=false", text):
    raise SystemExit(f"Driver or platform self-test failed ({machine}).")
if "[SELFTEST] ALL PASSED" not in text:
    raise SystemExit(f"Self-tests did not all pass in QEMU ({machine})!")
PY
    rm -f "$TMP_LOG"
    echo "=== QEMU ${MACHINE} verification PASSED ==="
done

if [[ "$GIC_VERSION" == "both" || "$GIC_VERSION" == "3" ]]; then
    python3 "${REPO_ROOT}/tools/testing/test-recovery.py" "$QEMU" "$IMAGE" --initrd "$INITRD"
fi
