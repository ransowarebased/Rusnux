//! Build script for `rusnux`: selects the board linker script, builds the
//! QEMU `init-smoke` EL0 binary when `board-qemu-virt` is enabled, and configures
//! self-relocatable PIE link flags.

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let qemu = env::var_os("CARGO_FEATURE_BOARD_QEMU_VIRT").is_some();
    let ginkgo = env::var_os("CARGO_FEATURE_BOARD_SM6125_GINKGO").is_some();

    if qemu && ginkgo {
        panic!("Enable exactly one board feature: board-qemu-virt OR board-sm6125-ginkgo");
    }

    if qemu {
        let test = manifest_dir.join("../tools/testing/selftests/init-smoke");
        for file in ["build.ps1", "init.S", "init.ld"] {
            println!("cargo:rerun-if-changed={}", test.join(file).display());
        }
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(test.join("build.ps1"))
            .arg("-OutputDir")
            .arg(env::var_os("OUT_DIR").unwrap())
            .status()
            .expect("could not start the init-smoke build");
        assert!(status.success(), "init-smoke build failed");
    }

    let linker_script = if ginkgo {
        manifest_dir.join("../arch/arm64/boards/sm6125-ginkgo/linker.ld")
    } else {
        manifest_dir.join("../arch/arm64/boards/qemu-virt/linker.ld")
    };

    println!("cargo:rerun-if-changed={}", linker_script.display());
    println!("cargo:rustc-link-arg=-T{}", linker_script.display());
    println!("cargo:rustc-link-arg=--gc-sections");
    // Emit a self-relocatable PIE (R_AARCH64_RELATIVE in .rela.dyn) linked at 0x0
    // so _start can relocate the kernel at ANY DDR address chosen by ABL/Odin/QEMU.
    println!("cargo:rustc-link-arg=-pie");
    println!("cargo:rustc-link-arg=--no-dynamic-linker");
    println!("cargo:rustc-link-arg=-Bsymbolic");
    // Prebuilt rustup core/alloc contain R_AARCH64_ABS64 data pointers in .rodata;
    // -z notext emits R_AARCH64_RELATIVE entries in .rela.dyn for them.
    println!("cargo:rustc-link-arg=-z");
    println!("cargo:rustc-link-arg=notext");
}
