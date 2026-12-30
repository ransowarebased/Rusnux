//! Minimal ELF64 PIE loader for the x86-64 bring-up harness.
use crate::mm::{Space, BASE, END, PAGE};
use rusnux_uapi::types::{AuxvType, MmapProt};

#[cfg(feature = "disk-root")]
pub(crate) const LOADER_PATH: &str = "/lib64/ld-linux-x86-64.so.2";
const INTERP: usize = BASE + 0x400000;
const LIMIT: usize = 0x400000;
pub(super) const ARG_COUNT: usize = if cfg!(feature = "disk-root") { 128 } else { 32 };
pub(super) const ARG_LEN: usize = if cfg!(feature = "disk-root") {
    1024
} else {
    256
};
fn word(data: &[u8], i: usize) -> Option<usize> {
    Some(usize::from_le_bytes(data.get(i..i + 8)?.try_into().ok()?))
}
struct Image {
    entry: usize,
    phdr: usize,
    count: usize,
    dynamic: bool,
}
pub(crate) fn valid_header(data: &[u8]) -> bool {
    data.len() >= 64
        && &data[..7] == b"\x7fELF\x02\x01\x01"
        && data[16..20] == [3, 0, 62, 0]
        && data[54..56] == [56, 0]
}
fn load(vm: &mut Space, data: &[u8], base: usize) -> Option<Image> {
    if !valid_header(data) {
        return None;
    }
    let count = u16::from_le_bytes(data.get(56..58)?.try_into().ok()?) as usize;
    let off = word(data, 32)?;
    let len = count * 56;
    let headers = data.get(off..off.checked_add(len)?)?;
    let entry = word(data, 24)?;
    let mut phdr = None;
    let mut executable = false;
    let mut dynamic = false;
    for h in headers.chunks_exact(56) {
        let kind = u32::from_le_bytes(h[..4].try_into().ok()?);
        if kind != 1 && kind != 3 {
            continue;
        }
        let at = word(h, 8)?;
        let addr = word(h, 16)?;
        let size = word(h, 32)?;
        let mem = word(h, 40)?;
        let bytes = data.get(at..at.checked_add(size)?)?;
        if kind == 3 {
            if dynamic || bytes != b"/lib64/ld-linux-x86-64.so.2\0" {
                return None;
            }
            dynamic = true;
            continue;
        }
        if size > mem || addr.checked_add(mem)? > LIMIT || at % PAGE != addr % PAGE {
            return None;
        }
        if mem == 0 {
            continue;
        }
        let prot = (h[4] & 7).reverse_bits() >> 5;
        let wx = (MmapProt::WRITE | MmapProt::EXEC) as u8;
        if prot & wx == wx {
            return None;
        }
        if at <= off && off + len <= at + size {
            phdr = Some(base + addr + (off - at));
        }
        if (addr..addr + mem).contains(&entry) && prot & (MmapProt::EXEC as u8) != 0 {
            executable = true;
        }
        vm.map(base + addr, mem, prot as usize)?;
        let dst = vm.bytes(base + addr, mem)?;
        dst[..size].copy_from_slice(bytes);
        dst[size..].fill(0);
    }
    if !executable {
        return None;
    }
    Some(Image {
        entry: base + entry,
        phdr: phdr?,
        count,
        dynamic,
    })
}

pub(crate) fn prepare(
    vm: &mut Space,
    exe: &[u8],
    loader: &[u8],
    args: &[&str],
    env: &[&str],
) -> Option<(usize, usize)> {
    let app = load(vm, exe, BASE)?;
    let (ip, ld) = if app.dynamic {
        let image = load(vm, loader, INTERP)?;
        if image.dynamic {
            return None;
        }
        (image.entry, INTERP)
    } else {
        (app.entry, 0)
    };
    vm.map(END - 0x200000, 0x200000, 3)?;
    if args.is_empty() || args.len() + env.len() > ARG_COUNT {
        return None;
    }
    let mut argv = [0usize; ARG_COUNT + 2];
    let mut top = END;
    for (i, s) in args.iter().chain(env).enumerate() {
        top = top.checked_sub(s.len() + 1)?;
        if top < END - 0x10000 {
            return None;
        }
        vm.bytes(top, s.len())?.copy_from_slice(s.as_bytes());
        argv[if i < args.len() { i } else { i + 1 }] = top;
    }
    top -= 16;
    super::abi::random(vm.bytes(top, 16)?).ok()?;
    let aux = [
        AuxvType::AT_PHDR,
        app.phdr,
        AuxvType::AT_PHENT,
        56,
        AuxvType::AT_PHNUM,
        app.count,
        AuxvType::AT_PAGESZ,
        PAGE,
        AuxvType::AT_BASE,
        ld,
        AuxvType::AT_ENTRY,
        app.entry,
        AuxvType::AT_UID,
        0,
        AuxvType::AT_EUID,
        0,
        AuxvType::AT_GID,
        0,
        AuxvType::AT_EGID,
        0,
        AuxvType::AT_CLKTCK,
        100,
        AuxvType::AT_SECURE,
        0,
        AuxvType::AT_RANDOM,
        top,
        AuxvType::AT_EXECFN,
        argv[0],
        AuxvType::AT_NULL,
        0,
    ];
    let sp = (top - 8 * (args.len() + env.len() + 3 + aux.len())) & !15;
    for (i, v) in [args.len()]
        .into_iter()
        .chain(argv[..args.len() + env.len() + 2].iter().copied())
        .chain(aux)
        .enumerate()
    {
        vm.bytes(sp + i * 8, 8)?.copy_from_slice(&v.to_le_bytes());
    }
    Some((ip, sp))
}
