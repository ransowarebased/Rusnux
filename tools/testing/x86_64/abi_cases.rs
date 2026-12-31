// Manifest of the ISO-free suite (test-x86_64.py --abi-only). It defines the same
// constants as cases.rs, with programs assembled from this directory only.
const LOADER: &[u8] = &[];
const LIBC: &[u8] = &[];
const INIT: &[u8] = include_bytes!("prompt.elf");
const SHELL: &[u8] = INIT;
const PROGRAMS: &[(&str, &[u8])] = &[("/bin/dash", SHELL)];
const CASES: &[(&[u8], &[&str], &[u8], usize)] = &[
    (include_bytes!("abi.elf"), &["abi-probe"], b"", 0),
    (INIT, &["prompt", "argv-ok"], b"argv-ok\n", 7),
];
