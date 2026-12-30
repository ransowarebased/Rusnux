use super::namespace::vfs_to_errno;
use crate::binfmt_elf::Elf64Image;
use crate::binfmt_script::parse_shebang;
use crate::{
    elf_load::{DynamicLoadPlan, DEFAULT_EXE_LOAD_BIAS},
    vfs::{NodeKind, Vfs},
};
use alloc::{borrow::Cow, string::String, vec::Vec};
use rusnux_uapi::errno::Errno;
/// Owned arguments copied before switching away from the calling address space.
pub struct ExecArgs {
    /// Original pathname, also used for AT_EXECFN and script arguments.
    pub path: String,
    /// Argument vector, including `argv[0]`.
    pub argv: Vec<String>,
    /// Environment inherited by the new program.
    pub env: Vec<String>,
}

pub fn read_owned(vfs: &Vfs, path: &str) -> Result<Vec<u8>, Errno> {
    const MAX_EXEC_BYTES: u64 = 4 * 1024 * 1024;
    let stat = vfs.stat(path).map_err(vfs_to_errno)?;
    if stat.kind != NodeKind::Regular || (stat.mode & 0o111) == 0 {
        return Err(Errno::EACCES);
    }
    if stat.size == 0 || stat.size > MAX_EXEC_BYTES {
        return Err(Errno::ENOEXEC);
    }
    let total = stat.size as usize;
    let mut buf = Vec::new();
    buf.try_reserve_exact(total).map_err(|_| Errno::ENOMEM)?;
    buf.resize(total, 0);
    let mut off = 0usize;
    while off < total {
        let n = vfs
            .read(path, off as u64, &mut buf[off..])
            .map_err(vfs_to_errno)?;
        if n == 0 {
            return Err(Errno::EIO);
        }
        off += n;
    }
    Ok(buf)
}

pub fn read_executable(vfs: &Vfs, path: &str) -> Result<Cow<'static, [u8]>, Errno> {
    if let Some(bytes) = vfs.static_executable(path) {
        return Ok(Cow::Borrowed(bytes));
    }
    read_owned(vfs, path).map(Cow::Owned)
}

pub struct Executable<'a> {
    pub path: String,
    pub interpreters: Vec<String>,
    pub argv: Vec<String>,
    bytes: Cow<'a, [u8]>,
    interpreter: Option<Cow<'static, [u8]>>,
}

impl<'a> Executable<'a> {
    // Both PID 1 and execve resolve the entire chain before replacing any mappings.
    pub fn resolve(
        vfs: &Vfs,
        absolute: impl Fn(&str) -> String,
        filename: &str,
        mut argv: Vec<String>,
        mut bytes: Cow<'a, [u8]>,
    ) -> Result<Self, Errno> {
        let mut name = String::from(filename);
        let mut interpreters = Vec::new();
        let mut depth = 0;
        while let Some((interp, opt)) = parse_shebang(&bytes)? {
            if depth == 4 {
                return Err(Errno::ELOOP);
            }
            depth += 1;
            interpreters.push(absolute(&interp));
            bytes = read_executable(vfs, &absolute(&interp))?;
            let mut next = Vec::with_capacity(argv.len() + 2);
            next.push(interp.clone());
            next.extend(opt);
            next.push(name);
            next.extend(argv.into_iter().skip(1));
            name = interp;
            argv = next;
        }
        if argv.is_empty() {
            argv.push(String::new());
        }
        let elf = Elf64Image::parse(&bytes).map_err(|_| Errno::ENOEXEC)?;
        let bias = if elf.is_pie() {
            DEFAULT_EXE_LOAD_BIAS
        } else {
            0
        };
        elf.validate_exec(bias, 0x0200_0000)
            .map_err(|_| Errno::ENOEXEC)?;
        let interpreter = if let Some(path) = elf.interp() {
            interpreters.push(absolute(path));
            let data = read_executable(vfs, &absolute(path))?;
            let ld = Elf64Image::parse(&data).map_err(|_| Errno::ELIBBAD)?;
            let bias = if ld.is_pie() { INTERP_BIAS } else { 0 };
            if ld.interp().is_some() || ld.validate_exec(bias, 0x0780_0000).is_err() {
                return Err(Errno::ELIBBAD);
            }
            Some(data)
        } else {
            None
        };
        Ok(Self {
            path: absolute(&name),
            interpreters,
            argv,
            bytes,
            interpreter,
        })
    }

    pub fn plan<'b>(
        &'b self,
        random: [u8; 16],
        execfn: &'b str,
        argv: &'b [&'b str],
        envp: &'b [&'b str],
    ) -> DynamicLoadPlan<'b> {
        DynamicLoadPlan {
            exe_bytes: &self.bytes,
            exe_load_bias: DEFAULT_EXE_LOAD_BIAS,
            interp_bytes: self.interpreter.as_deref(),
            interp_load_bias: INTERP_BIAS,
            stack_top: 0x07f0_0000,
            stack_pages: 128,
            argv,
            envp,
            execfn,
            random,
            exe_path: &self.path,
            effective_ids: (0, 0),
            uid: 0,
            gid: 0,
        }
    }
}

// Within the private 128 MiB user window, above the normal mmap cursor.
const INTERP_BIAS: u64 = 0x0600_0000;
