//! Assemble the arm64 vDSO as a standalone, position-independent ELF image.
use std::{env, path::PathBuf, process::Command};

pub(super) fn assemble() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let src = "arm64/kernel/vdso";
    println!("cargo:rerun-if-changed={src}");
    let obj = out.join("vdso.o");
    let so = out.join("vdso.so");
    assert!(Command::new("clang")
        .current_dir(src)
        .args(["--target=aarch64-none-elf", "-c", "vdso.S", "-o"])
        .arg(&obj)
        .status()
        .expect("clang required to assemble the arm64 vDSO")
        .success());
    assert!(Command::new(if cfg!(windows) {
        "ld.lld.exe"
    } else {
        "ld.lld"
    })
    .current_dir(src)
    .args([
        "-shared",
        "-s",
        "--hash-style=both",
        "-soname",
        "linux-vdso.so.1",
        "-T",
        "vdso.lds",
        "-z",
        "max-page-size=4096",
        "-o"
    ])
    .arg(&so)
    .arg(obj)
    .status()
    .expect("ld.lld required to link the arm64 vDSO")
    .success());
    assert!(
        so.metadata().unwrap().len() <= 4096,
        "vDSO exceeds one page"
    );
}
