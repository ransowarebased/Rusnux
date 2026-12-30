//! `arch/x86/kernel/signal.rs` is shared with `rusnux-kernel-core`; this cfg
//! selects the half that belongs to the standalone boot image.
fn main() {
    println!("cargo::rustc-cfg=rusnux_boot_x86");
    println!("cargo::rerun-if-changed=build.rs");
}
