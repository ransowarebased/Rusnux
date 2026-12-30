#!/usr/bin/env bash
# Build (optional), pack pinned Alpine static BusyBox initramfs, and run in QEMU.
set -euo pipefail

TEST_MODE=0
TRACE_MODE=0
NO_BUILD=0
RELEASE=0
GIC_VERSION=2

while [[ $# -gt 0 ]]; do
    case "$1" in
        --test) TEST_MODE=1; shift ;;
        --trace) TRACE_MODE=1; shift ;;
        --no-build) NO_BUILD=1; shift ;;
        --release) RELEASE=1; shift ;;
        --gic)
            GIC_VERSION="${2:?--gic requires 2 or 3}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--test] [--trace] [--no-build] [--release] [--gic 2|3]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

case "$GIC_VERSION" in
    2|3) ;;
    *)
        echo "Invalid --gic value: $GIC_VERSION" >&2
        exit 2
        ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "$NO_BUILD" -eq 0 ]]; then
    BUILD_ARGS=()
    if [[ "$RELEASE" -eq 1 ]]; then BUILD_ARGS+=(--release); fi
    bash "${REPO_ROOT}/scripts/build.sh" "${BUILD_ARGS[@]}"
fi

python3 "${REPO_ROOT}/scripts/initramfs.py"

OPTIONS=(--gic "$GIC_VERSION")
if [[ "$TEST_MODE" -eq 1 ]]; then OPTIONS+=(--test); fi
if [[ "$TRACE_MODE" -eq 1 ]]; then OPTIONS+=(--trace); fi
python3 "${REPO_ROOT}/tools/testing/busybox.py" "${OPTIONS[@]}"
