//! Build the userspace helper for the selected architecture.
mod arm64 {
    pub(crate) mod kernel {
        pub(crate) mod vdso {
            pub(crate) mod build;
        }
    }
}

fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    // Hosted tests exercise the ARM64 image loader with the real trampoline.
    if arch == "aarch64" || !matches!(os.as_str(), "none" | "uefi") {
        arm64::kernel::vdso::build::assemble();
    }
}
