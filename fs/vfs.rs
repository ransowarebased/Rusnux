//! Virtual File System (VFS) core traits, mount table, and built-in
//! virtual filesystems (`devtmpfs`, `procfs`, `sysfs`, `tmpfs`).

pub use crate::char_dev;
pub use crate::sysfs;
pub use rusnux_mm::shmem as tmpfs;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub use rusnux_linux::vfs::*;
pub use sysfs::SysFs;
pub use tmpfs::TmpFs;

/// Driver for the node at `rel` when it is a device special file.
fn device_ops(fs: &dyn Filesystem, rel: &str) -> Result<Option<Arc<dyn FileOps>>, VfsError> {
    // A failing lookup is reported by the filesystem's own operation.
    let Ok(st) = fs.lookup(rel) else {
        return Ok(None);
    };
    char_dev::device_ops(&st)
}

/// Entry binding an absolute mount path to a mounted [`Filesystem`].
pub struct MountPoint {
    /// Normalized absolute mount path (no trailing slash except for `"/"`).
    pub path: String,
    /// Mounted filesystem, shared between mount namespaces and bind mounts.
    pub fs: Arc<dyn Filesystem>,
    /// Optional mount options string overriding [`Filesystem::mount_opts`].
    pub opts: Option<String>,
}

/// Mount-table VFS dispatching absolute paths by longest mount prefix with
/// path normalization and cross-mount symlink resolution.
pub struct Vfs {
    mounts: Vec<MountPoint>,
}

impl Vfs {
    /// Creates an empty VFS with no mounted filesystems.
    pub const fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    /// Mounts `fs` at absolute path `mount_path` (e.g. `"/dev"`, `"/proc"`, `"/sys"`, `"/tmp"`).
    pub fn mount(&mut self, mount_path: &str, fs: Box<dyn Filesystem>) -> Result<(), VfsError> {
        let normalized = normalize_mount_path(mount_path);
        if self.mounts.iter().any(|m| m.path == normalized) {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts.push(MountPoint {
            path: normalized,
            fs: Arc::from(fs),
            opts: None,
        });
        Ok(())
    }

    /// Mounts `fs` on top of whatever is at `mount_path`, as `mount(2)` does.
    /// `sysfs` and `devtmpfs` have a single instance each, so mounting one
    /// twice on the same point is `AlreadyExists`.
    pub fn mount_over(
        &mut self,
        mount_path: &str,
        fs: Box<dyn Filesystem>,
    ) -> Result<(), VfsError> {
        let path = normalize_mount_path(mount_path);
        let top = self.mounts.iter().rev().find(|m| m.path == path);
        let single = matches!(fs.fs_type(), "sysfs" | "devtmpfs");
        if single && top.is_some_and(|m| m.fs.fs_type() == fs.fs_type()) {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts.push(MountPoint {
            path,
            fs: Arc::from(fs),
            opts: None,
        });
        Ok(())
    }

    /// Stacks a bind mount at `mount_path`, whatever is already there.
    pub fn mount_bind(&mut self, mount_path: &str, fs: Box<dyn Filesystem>) {
        self.mounts.push(MountPoint {
            path: normalize_mount_path(mount_path),
            fs: Arc::from(fs),
            opts: None,
        });
    }

    /// Overrides the options text emitted in `/proc/mounts` and `/proc/self/mountinfo`
    /// for the topmost mount at `mount_path`.
    pub fn set_mount_opts(&mut self, mount_path: &str, opts: String) -> Result<(), VfsError> {
        let target = normalize_mount_path(mount_path);
        let mp = self
            .mounts
            .iter_mut()
            .rev()
            .find(|m| m.path == target)
            .ok_or(VfsError::NotFound)?;
        mp.opts = Some(opts);
        Ok(())
    }

    /// Copies the mount table for a new mount namespace.
    pub fn clone_table(&self) -> Self {
        Self {
            mounts: self
                .mounts
                .iter()
                .map(|m| MountPoint {
                    path: m.path.clone(),
                    fs: Arc::clone(&m.fs),
                    opts: m.opts.clone(),
                })
                .collect(),
        }
    }

    /// The filesystem and mount-relative path behind absolute `path`.
    pub fn backing(&self, path: &str) -> Result<(Arc<dyn Filesystem>, String), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        Ok((Arc::clone(&mp.fs), rel))
    }

    /// Unmounts the topmost mount at exactly `path`. `detach` also drops the
    /// mounts below it.
    pub fn unmount(&mut self, path: &str, detach: bool) -> Result<(), VfsError> {
        let target = normalize_mount_path(path);
        if target == "/" {
            return Err(VfsError::Busy);
        }
        let index = self
            .mounts
            .iter()
            .rposition(|m| m.path == target)
            .ok_or(VfsError::InvalidArg)?;
        let below = |m: &MountPoint| {
            m.path
                .strip_prefix(target.as_str())
                .is_some_and(|r| r.starts_with('/'))
        };
        if !detach && self.mounts.iter().any(below) {
            return Err(VfsError::Busy);
        }
        self.mounts.remove(index);
        self.mounts.retain(|m| !below(m));
        Ok(())
    }

    pub fn static_executable(&self, path: &str) -> Option<&'static [u8]> {
        let (mount, rel) = self.resolve_mount(path).ok()?;
        mount.fs.static_executable(rel)
    }

    fn resolve_mount<'a, 'b>(
        &'a self,
        abs_norm: &'b str,
    ) -> Result<(&'a MountPoint, &'b str), VfsError> {
        let mut best: Option<(&MountPoint, &str)> = None;
        for mp in &self.mounts {
            if mp.path == "/" {
                let rel = abs_norm.trim_start_matches('/');
                if best.is_none() {
                    best = Some((mp, rel));
                }
            } else if abs_norm == mp.path {
                if best.map(|(b, _)| mp.path.len() >= b.path.len()).unwrap_or(true) {
                    best = Some((mp, ""));
                }
            } else if let Some(rest) = abs_norm.strip_prefix(mp.path.as_str()) {
                if let Some(rel) = rest.strip_prefix('/') {
                    if best.map(|(b, _)| mp.path.len() >= b.path.len()).unwrap_or(true) {
                        best = Some((mp, rel));
                    }
                }
            }
        }
        best.ok_or(VfsError::NotFound)
    }

    fn expand_symlink(&self, link_abs: &str, rest: &str) -> Result<String, VfsError> {
        let (mp, rel) = self.resolve_mount(link_abs)?;
        let target = mp.fs.readlink(rel)?;
        let base = if target.starts_with('/') {
            target
        } else {
            let parent = parent_abs(link_abs);
            join_abs(parent, &target)
        };
        if rest.is_empty() {
            Ok(normalize_abs(&base))
        } else {
            Ok(normalize_abs(&join_abs(&base, rest)))
        }
    }

    fn find_intermediate_symlink(&self, abs_norm: &str, include_last: bool) -> Result<Option<(String, String)>, VfsError> {
        let trimmed = abs_norm.trim_start_matches('/');
        if trimmed.is_empty() {
            return Ok(None);
        }
        let mut prefix = String::new();
        let mut parts = trimmed.split('/').peekable();
        while let Some(part) = parts.next() {
            let is_last = parts.peek().is_none();
            if is_last && !include_last {
                break;
            }
            prefix.push('/');
            prefix.push_str(part);
            let Ok((mp, rel)) = self.resolve_mount(&prefix) else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }
            match mp.fs.llookup(rel) {
                Ok(st) if st.kind == NodeKind::Symlink => {
                    let rest = if is_last {
                        String::new()
                    } else {
                        let tail_start = prefix.len().saturating_add(1);
                        abs_norm.get(tail_start..).unwrap_or("").to_string()
                    };
                    return Ok(Some((prefix, rest)));
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        Ok(None)
    }

    fn resolve_follow(
        &self,
        abs_path: &str,
        follow_last: bool,
    ) -> Result<(&MountPoint, String), VfsError> {
        let mut current = normalize_abs(abs_path);
        for _ in 0..=MAX_SYMLINK_DEPTH {
            let (mp, rel) = self.resolve_mount(&current)?;
            // Exact mount root never expands as a symlink.
            if rel.is_empty() {
                return Ok((mp, String::new()));
            }
            if follow_last {
                match mp.fs.llookup(rel) {
                    Ok(st) if st.kind == NodeKind::Symlink => {
                        current = self.expand_symlink(&current, "")?;
                        continue;
                    }
                    Ok(_) => return Ok((mp, rel.to_string())),
                    Err(VfsError::NotFound | VfsError::NotADirectory) => {
                        if let Some((link_abs, rest)) =
                            self.find_intermediate_symlink(&current, false)?
                        {
                            current = self.expand_symlink(&link_abs, &rest)?;
                            continue;
                        }
                        return Ok((mp, rel.to_string()));
                    }
                    Err(_) => return Ok((mp, rel.to_string())),
                }
            } else {
                if let Some((link_abs, rest)) = self.find_intermediate_symlink(&current, false)? {
                    current = self.expand_symlink(&link_abs, &rest)?;
                    continue;
                }
                return Ok((mp, rel.to_string()));
            }
        }
        Err(VfsError::Loop)
    }

    /// Resolve the same mount and inode as stat or lstat, including cross-mount links.
    pub fn security_inode(
        &self,
        path: &str,
        follow: bool,
    ) -> Result<(&dyn Filesystem, Stat, String), VfsError> {
        let (mp, rel) = self.resolve_follow(path, follow)?;
        let stat = if follow { mp.fs.lookup(&rel)? } else { mp.fs.llookup(&rel)? };
        Ok((mp.fs.as_ref(), stat, rel))
    }

    /// Looks up metadata for absolute `path`, following symbolic links.
    pub fn stat(&self, path: &str) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.lookup(&rel)
    }

    /// Looks up metadata for absolute `path` without following a trailing symlink.
    pub fn lstat(&self, path: &str) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        mp.fs.llookup(&rel)
    }

    /// Reads bytes from absolute `path` at `offset` into `buf`.
    pub fn read(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        match device_ops(mp.fs.as_ref(), &rel)? {
            Some(ops) => ops.read(offset, buf),
            None => mp.fs.read(&rel, offset, buf),
        }
    }

    /// Reads up to 4096 bytes from the beginning of `path` into an owned buffer.
    pub fn read_all(&self, path: &str) -> Result<Vec<u8>, VfsError> {
        let mut out = vec![0u8; 4096];
        let n = self.read(path, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Writes `buf` to absolute `path` at `offset`.
    pub fn write(&self, path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        match device_ops(mp.fs.as_ref(), &rel)? {
            Some(ops) => ops.write(offset, buf),
            None => mp.fs.write(&rel, offset, buf),
        }
    }

    /// Dispatches an `ioctl` command to absolute `path`.
    pub fn ioctl(&self, path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        match device_ops(mp.fs.as_ref(), &rel)? {
            Some(ops) => ops.ioctl(cmd, arg),
            None => mp.fs.ioctl(&rel, cmd, arg),
        }
    }

    /// Lists entries in the directory at absolute `path`, synthesizing direct
    /// child mount points when they are absent from the underlying directory.
    pub fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let dir_abs = {
            let mut current = normalize_abs(path);
            let mut resolved = None;
            for _ in 0..=MAX_SYMLINK_DEPTH {
                let (mp, rel) = self.resolve_mount(&current)?;
                if !rel.is_empty() {
                    if let Ok(st) = mp.fs.llookup(rel) {
                        if st.kind == NodeKind::Symlink {
                            current = self.expand_symlink(&current, "")?;
                            continue;
                        }
                    } else if let Some((link_abs, rest)) =
                        self.find_intermediate_symlink(&current, false)?
                    {
                        current = self.expand_symlink(&link_abs, &rest)?;
                        continue;
                    }
                }
                resolved = Some(current);
                break;
            }
            resolved.ok_or(VfsError::Loop)?
        };
        let (mp, rel) = self.resolve_mount(&dir_abs)?;
        let mut entries = mp.fs.readdir(rel)?;
        for child_mp in &self.mounts {
            if child_mp.path == "/" || child_mp.path == dir_abs {
                continue;
            }
            if parent_abs(&child_mp.path) == dir_abs {
                let name = child_mp
                    .path
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() && !entries.iter().any(|e| e.name == name) {
                    let ino = child_mp.fs.lookup("").map(|s| s.ino).unwrap_or(1);
                    entries.push(DirEntry {
                        ino,
                        kind: NodeKind::Directory,
                        name: name.to_string(),
                    });
                }
            }
        }
        Ok(entries)
    }

    /// Creates a regular file at absolute `path`.
    pub fn create(&self, path: &str, mode: u32, exclusive: bool) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(if exclusive {
                VfsError::AlreadyExists
            } else {
                VfsError::IsADirectory
            });
        }
        mp.fs.create(&rel, mode, exclusive)
    }

    /// Creates a directory at absolute `path`.
    pub fn mkdir(&self, path: &str, mode: u32) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        mp.fs.mkdir(&rel, mode)
    }

    /// Removes a non-directory entry at absolute `path` (does not follow trailing symlink).
    pub fn unlink(&self, path: &str) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::IsADirectory);
        }
        mp.fs.unlink(&rel)
    }

    /// Removes an empty directory at absolute `path`.
    pub fn rmdir(&self, path: &str) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::InvalidArg);
        }
        mp.fs.rmdir(&rel)
    }

    /// Renames or moves `old_path` to `new_path` within the same mounted filesystem.
    pub fn rename(&self, old_path: &str, new_path: &str) -> Result<(), VfsError> {
        let (old_mp, old_rel) = self.resolve_follow(old_path, false)?;
        let (new_mp, new_rel) = self.resolve_follow(new_path, false)?;
        if old_mp.path != new_mp.path {
            return Err(VfsError::CrossDevice);
        }
        old_mp.fs.rename(&old_rel, &new_rel)
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    pub fn symlink(&self, target: &str, link_path: &str) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(link_path, false)?;
        if rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        mp.fs.symlink(target, &rel)
    }

    /// Creates a hard link at `new_path` referring to `old_path` within the same mount.
    pub fn link(&self, old_path: &str, new_path: &str) -> Result<Stat, VfsError> {
        let (old_mp, old_rel) = self.resolve_follow(old_path, false)?;
        let (new_mp, new_rel) = self.resolve_follow(new_path, false)?;
        if old_mp.path != new_mp.path {
            return Err(VfsError::CrossDevice);
        }
        if new_rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        old_mp.fs.link(&old_rel, &new_rel)
    }

    /// Reads the target string of a symbolic link at `path` (does not follow trailing symlink).
    pub fn readlink(&self, path: &str) -> Result<String, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        mp.fs.readlink(&rel)
    }

    /// Resizes a regular file at `path` to `size` bytes.
    pub fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.truncate(&rel, size)
    }

    /// Updates permission bits on `path`.
    pub fn chmod(&self, path: &str, mode: u32) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.chmod(&rel, mode)
    }

    /// Updates owner `uid`/`gid` on `path` (`None` leaves the field unchanged).
    pub fn chown(
        &self,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.chown(&rel, uid, gid)
    }

    /// Updates owner `uid`/`gid` on `path` without following a trailing symlink.
    pub fn lchown(
        &self,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        mp.fs.chown(&rel, uid, gid)
    }

    /// Updates access/modification timestamps (`(sec, nsec)`) on `path`.
    pub fn utimes(
        &self,
        path: &str,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.utimes(&rel, atime, mtime)
    }

    /// Creates a special or regular node at `path`.
    pub fn mknod(
        &self,
        path: &str,
        kind: NodeKind,
        mode: u32,
        rdev: u64,
    ) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        mp.fs.mknod(&rel, kind, mode, rdev)
    }

    /// Returns filesystem-level statistics for the mount owning `path`.
    pub fn statfs(&self, path: &str) -> Result<VfsStatFs, VfsError> {
        let (mp, _) = self.resolve_follow(path, true)?;
        mp.fs.statfs()
    }

    /// Formats active mounts in `/proc/mounts` format.
    pub fn format_mounts(&self) -> String {
        let mut out = String::new();
        for mp in &self.mounts {
            let opts = mp.opts.as_deref().unwrap_or_else(|| mp.fs.mount_opts());
            out.push_str(mp.fs.fs_type());
            out.push(' ');
            out.push_str(&mp.path);
            out.push(' ');
            out.push_str(mp.fs.fs_type());
            out.push(' ');
            out.push_str(opts);
            out.push_str(" 0 0\n");
        }
        out
    }

    /// Formats active mounts in `/proc/self/mountinfo` format.
    pub fn format_mountinfo(&self) -> String {
        use core::fmt::Write;
        let mut out = String::new();
        for (idx, mp) in self.mounts.iter().enumerate() {
            let id = idx + 1;
            let parent = if mp.path == "/" { 0 } else { 1 };
            let opts = mp.opts.as_deref().unwrap_or_else(|| mp.fs.mount_opts());
            let rw = if mp.fs.is_read_only() || opts == "ro" || opts.starts_with("ro,") {
                "ro"
            } else {
                "rw"
            };
            let fs_type = mp.fs.fs_type();
            let _ = writeln!(
                out,
                "{id} {parent} 0:{id} / {} {rw} - {fs_type} {fs_type} {opts}",
                mp.path
            );
        }
        out
    }

    /// Returns the number of mounted filesystems.
    pub fn mount_count(&self) -> usize {
        self.mounts.len()
    }
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_mount_path(path: &str) -> String {
    normalize_abs(path)
}

fn parent_abs(abs_norm: &str) -> &str {
    if abs_norm == "/" {
        return "/";
    }
    match abs_norm.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((p, _)) => p,
    }
}

fn join_abs(base: &str, rel: &str) -> String {
    let mut out = String::with_capacity(base.len() + 1 + rel.len());
    out.push_str(base);
    if !base.ends_with('/') {
        out.push('/');
    }
    out.push_str(rel);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyFs(&'static str, bool);
    impl Filesystem for DummyFs {
        fn fs_type(&self) -> &'static str {
            self.0
        }
        fn lookup(&self, _: &str) -> Result<Stat, VfsError> {
            Ok(Stat::new(1, NodeKind::Directory, 0o755, 0, 0))
        }
        fn read(&self, _: &str, _: u64, _: &mut [u8]) -> Result<usize, VfsError> {
            Ok(0)
        }
        fn write(&self, _: &str, _: u64, _: &[u8]) -> Result<usize, VfsError> {
            Err(VfsError::ReadOnly)
        }
        fn ioctl(&self, _: &str, _: u32, _: usize) -> Result<isize, VfsError> {
            Err(VfsError::NotSupported)
        }
        fn readdir(&self, _: &str) -> Result<Vec<DirEntry>, VfsError> {
            Ok(Vec::new())
        }
        fn is_read_only(&self) -> bool {
            self.1
        }
    }

    #[test]
    fn format_mountinfo_emits_expected_lines_with_opt_overrides() {
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(DummyFs("overlay", false))).unwrap();
        vfs.set_mount_opts(
            "/",
            "rw,lowerdir=a.sfs:b.sfs,upperdir=sata0.2".to_string(),
        )
        .unwrap();
        vfs.mount("/proc", Box::new(DummyFs("proc", false))).unwrap();
        vfs.set_mount_opts("/proc", "ro".to_string()).unwrap();
        assert_eq!(
            vfs.format_mountinfo(),
            "1 0 0:1 / / rw - overlay overlay rw,lowerdir=a.sfs:b.sfs,upperdir=sata0.2\n\
             2 1 0:2 / /proc ro - proc proc ro\n"
        );
        assert_eq!(
            vfs.set_mount_opts("/missing", "ro".to_string()),
            Err(VfsError::NotFound)
        );
    }
}
