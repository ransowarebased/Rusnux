//! Link a single relocatable ARM64 kernel image.

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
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
