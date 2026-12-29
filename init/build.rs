//! Build the fallback EL0 self-test and link a single relocatable ARM64 image.

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    {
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

    let linker_script = manifest_dir.join("../arch/arm64/kernel/vmlinux.lds");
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
