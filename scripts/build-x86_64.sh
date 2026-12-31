#!/usr/bin/env bash
# Build (and optionally QEMU-boot-test) the x86-64 UEFI image on Linux/macOS.
set -euo pipefail

DO_TEST=0
DISK_ROOT=0
FIXTURES=""
LAYERS=""
QEMU_DIR="${QEMU_DIR:-}"
CPU="max"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --test)
            DO_TEST=1
            shift
            ;;
        --disk-root)
            DISK_ROOT=1
            shift
            ;;
        --fixtures)
            FIXTURES="${2:?--fixtures requires a path}"
            shift 2
            ;;
        --layers)
            LAYERS="${2:?--layers requires a path}"
            shift 2
            ;;
        --qemu-dir)
            QEMU_DIR="${2:?--qemu-dir requires a path}"
            shift 2
            ;;
        --cpu)
            CPU="${2:?--cpu requires a QEMU CPU model}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--disk-root [--layers PATH] | --fixtures PATH] [--test] [--cpu MODEL] [--qemu-dir DIR]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/out/x86_64"
FEATURES="uefi-boot"
MARKER="Rusnux x86_64 conventional RAM found, ExitBootServices OK"

if [[ "$DISK_ROOT" -eq 1 ]]; then
    if [[ -n "$FIXTURES" ]]; then
        echo "Select either --fixtures or --disk-root" >&2
        exit 2
    fi
    if [[ "$DO_TEST" -eq 1 ]]; then
        echo "Use tools/testing/test-x86_64-storage.py for the disk-root boot test" >&2
        exit 2
    fi
    if [[ -z "$LAYERS" ]]; then
        LAYERS="${REPO_ROOT}/tools/testing/x86_64/layers.txt"
    fi
    export RUSNUX_SFS
    RUSNUX_SFS="$(realpath "$LAYERS")"
    OUT_DIR="${OUT_DIR}/storage"
    FEATURES="disk-root"
elif [[ -n "$FIXTURES" ]]; then
    export RUSNUX_X86_FIXTURES
    RUSNUX_X86_FIXTURES="$(realpath "$FIXTURES")"
    OUT_DIR="${OUT_DIR}/userspace"
    FEATURES="userspace"
    MARKER="rusnux# "
fi

BOOT_DIR="${OUT_DIR}/esp/EFI/BOOT"
mkdir -p "$BOOT_DIR"

(cd "$REPO_ROOT" && cargo build --locked --release -p rusnux-boot-x86 --bin BOOTX64 --target x86_64-unknown-uefi --features "$FEATURES")
cp -f "${REPO_ROOT}/target/x86_64-unknown-uefi/release/BOOTX64.efi" "${BOOT_DIR}/BOOTX64.EFI"

if [[ "$DO_TEST" -eq 0 ]]; then
    exit 0
fi

QEMU_EXE="${QEMU_SYSTEM_X86_64:-}"
if [[ -z "$QEMU_EXE" && -n "$QEMU_DIR" && -x "${QEMU_DIR}/qemu-system-x86_64" ]]; then
    QEMU_EXE="${QEMU_DIR}/qemu-system-x86_64"
fi
if [[ -z "$QEMU_EXE" ]]; then
    QEMU_EXE="$(command -v qemu-system-x86_64 || true)"
fi
if [[ -z "$QEMU_EXE" ]]; then
    echo "qemu-system-x86_64 not found. Set QEMU_SYSTEM_X86_64, pass --qemu-dir, or add QEMU to PATH." >&2
    exit 1
fi

find_first_file() {
    for p in "$@"; do
        if [[ -n "$p" && -f "$p" ]]; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

QEMU_PREFIX="$(cd "$(dirname "$QEMU_EXE")/.." && pwd)"
FW_CODE="$(find_first_file \
    "${RUSNUX_OVMF_CODE:-}" \
    "${QEMU_DIR:+${QEMU_DIR}/share/edk2-x86_64-code.fd}" \
    "${QEMU_PREFIX}/share/qemu/edk2-x86_64-code.fd" \
    "/usr/share/OVMF/OVMF_CODE_4M.fd" \
    "/usr/share/OVMF/OVMF_CODE.fd" \
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd")" || {
    echo "EDK2/OVMF code firmware not found. Set RUSNUX_OVMF_CODE or install ovmf." >&2
    exit 1
}
FW_VARS="$(find_first_file \
    "${RUSNUX_OVMF_VARS:-}" \
    "${QEMU_DIR:+${QEMU_DIR}/share/edk2-i386-vars.fd}" \
    "${QEMU_PREFIX}/share/qemu/edk2-i386-vars.fd" \
    "/usr/share/OVMF/OVMF_VARS_4M.fd" \
    "/usr/share/OVMF/OVMF_VARS.fd" \
    "/usr/share/edk2/x64/OVMF_VARS.4m.fd")" || {
    echo "EDK2/OVMF vars firmware not found. Set RUSNUX_OVMF_VARS or install ovmf." >&2
    exit 1
}

LOG="${OUT_DIR}/serial.log"
QEMU_LOG="${OUT_DIR}/qemu.log"
: > "$LOG"
"$QEMU_EXE" --version > "${OUT_DIR}/qemu-version.txt"
cp -f "$FW_VARS" "${OUT_DIR}/vars.fd"

(
    cd "$OUT_DIR"
    exec "$QEMU_EXE" -machine q35 -cpu "$CPU" -m 512 -nic none -display none -monitor none -no-reboot \
        -drive "if=pflash,format=raw,readonly=on,file=${FW_CODE}" \
        -drive "if=pflash,format=raw,file=vars.fd" \
        -drive "format=raw,snapshot=on,file=fat:ro:esp" \
        -serial "file:serial.log" 2>"$QEMU_LOG"
) &
QEMU_PID=$!
trap 'kill "$QEMU_PID" 2>/dev/null || true; wait "$QEMU_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 450); do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        break
    fi
    if grep -Fq "$MARKER" "$LOG"; then
        echo "$MARKER"
        exit 0
    fi
    if grep -Eq 'FAULT|PANIC|FAILED' "$LOG"; then
        break
    fi
    sleep 0.2
done

echo "Boot failed. Check ${LOG} and ${QEMU_LOG}" >&2
exit 1
