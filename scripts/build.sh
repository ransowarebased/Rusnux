#!/usr/bin/env bash
# Build the unified Rusnux ARM64 kernel ELF and raw Image on Linux/macOS.
set -euo pipefail

BOARD=""
RELEASE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)
            RELEASE=1
            shift
            ;;
        --board)
            BOARD="${2:?--board requires a value}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--release] [--board generic|qemu-virt|sm6125-ginkgo|all]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

case "$BOARD" in
    ""|generic|qemu-virt|sm6125-ginkgo|all) ;;
    *)
        echo "Invalid --board value: $BOARD" >&2
        exit 2
        ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/out"
mkdir -p "$OUT_DIR"

OBJCOPY="${LLVM_OBJCOPY:-$(command -v llvm-objcopy || true)}"
if [[ -z "$OBJCOPY" ]]; then
    SYSROOT="$(rustc --print sysroot)"
    HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
    if [[ -x "${SYSROOT}/lib/rustlib/${HOST_TRIPLE}/bin/rust-objcopy" ]]; then
        OBJCOPY="${SYSROOT}/lib/rustlib/${HOST_TRIPLE}/bin/rust-objcopy"
    else
        echo "llvm-objcopy (or rust-objcopy) not found. Set LLVM_OBJCOPY or install LLVM." >&2
        exit 1
    fi
fi
READELF="${LLVM_READELF:-$(command -v llvm-readelf || true)}"

CARGO_ARGS=(build -p rusnux --locked --target aarch64-unknown-none)
if [[ "$RELEASE" -eq 1 ]]; then
    CARGO_ARGS+=(--release)
    PROFILE_DIR="release"
else
    PROFILE_DIR="debug"
fi

echo "=== Building unified Rusnux ARM64 Image ==="
(cd "$REPO_ROOT" && cargo "${CARGO_ARGS[@]}")

ELF_SRC="${REPO_ROOT}/target/aarch64-unknown-none/${PROFILE_DIR}/rusnux"
ELF_OUT="${OUT_DIR}/rusnux.elf"
IMG_OUT="${OUT_DIR}/rusnux.Image"

cp -f "$ELF_SRC" "$ELF_OUT"
"$OBJCOPY" -O binary "$ELF_OUT" "$IMG_OUT"

python3 - "$IMG_OUT" <<'PY'
import struct, sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
if len(data) < 64:
    raise SystemExit(f"Image too small: {len(data)} bytes")
if data[0x38:0x3c] != b"ARM\x64":
    raise SystemExit(f"Invalid ARM64 Image magic in {sys.argv[1]}: {data[0x38:0x3c]!r}")
text_off, image_size, flags = struct.unpack_from("<QQQ", data, 0x08)
print(f"  Image: {sys.argv[1]} ({len(data)} bytes, text_offset=0x{text_off:x}, image_size=0x{image_size:x}, flags=0x{flags:x})")
PY

echo "  ELF:   ${ELF_OUT} ($(wc -c < "$ELF_OUT") bytes)"
if [[ -n "$READELF" ]]; then
    "$READELF" -S "$ELF_OUT" | sed -n '1,18p'
fi

if [[ "$BOARD" == "all" ]]; then
    for alias in qemu-virt sm6125-ginkgo; do
        cp -f "$IMG_OUT" "${OUT_DIR}/rusnux-${alias}.Image"
        cp -f "$ELF_OUT" "${OUT_DIR}/rusnux-${alias}.elf"
    done
elif [[ "$BOARD" == "qemu-virt" || "$BOARD" == "sm6125-ginkgo" ]]; then
    cp -f "$IMG_OUT" "${OUT_DIR}/rusnux-${BOARD}.Image"
    cp -f "$ELF_OUT" "${OUT_DIR}/rusnux-${BOARD}.elf"
fi

echo "=== Build complete ==="
