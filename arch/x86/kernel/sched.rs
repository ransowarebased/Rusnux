//! One CPU, round robin on APIC ticks and syscall boundaries. Blocked requests retain all
//! arguments until an endpoint, child or signal changes their outcome.
use super::*;
use crate::mm::SLOTS;
use rusnux_uapi::{asm_x86::unistd_64 as x86_nr, types::CloneFlags};
struct Scheduler {
    tasks: [Task; SLOTS],
    io: Io,
    clock: Clock,
    next_pid: usize,
    timer: bool,
    ticks: usize,
}
impl Scheduler {
    fn fork(&mut self, i: usize, args: [usize; 7]) -> Result<usize, isize> {
        const ALLOWED_CLONE_FLAGS: u64 = CloneFlags::CLONE_CHILD_SETTID
            | CloneFlags::CLONE_CHILD_CLEARTID
            | CloneFlags::CLONE_VFORK
            | CloneFlags::CLONE_VM
            | CloneFlags::CSIGNAL;
        let [nr, flags, stack, _, ctid, ..] = args;
        let cflags = flags as u64;
        if nr == x86_nr::SYS_CLONE && (cflags & !ALLOWED_CLONE_FLAGS != 0 || stack != 0) {
            return Err(Errno::EINVAL.as_isize());
        }
        let j = self
            .tasks
            .iter()
            .position(|t| t.pid == 0)
            .ok_or(Errno::EAGAIN.as_isize())?;
        let [parent, child] = self.tasks.get_disjoint_mut([i, j]).unwrap();
        let pid = self.next_pid;
        self.next_pid += 1;
        child.vm.fork_from(&parent.vm);
        child.state = parent.state;
        child.pid = pid;
        child.parent = parent.pid;
        child.reg.robust = 0;
        child.reg.clear_tid = 0;
        child.signals.fork();
        child.ctx.regs[0] = 0;
        if nr == x86_nr::SYS_CLONE {
            if cflags & CloneFlags::CLONE_CHILD_SETTID != 0
                && child.vm.put(ctid, &(pid as u32).to_le_bytes()).is_err()
            {
                child.pid = 0;
                return Err(Errno::EFAULT.as_isize());
            }
            if cflags & CloneFlags::CLONE_CHILD_CLEARTID != 0 {
                child.reg.clear_tid = ctid;
            }
        }
        Ok(pid)
    }
    fn finish(&mut self, i: usize, status: usize) {
        let t = &mut self.tasks[i];
        t.state.reg.release(&mut t.vm, t.state.pid);
        t.zombie = Some(status);
        let (pid, parent) = (t.pid, t.parent);
        for other in &mut self.tasks {
            if other.live() && other.pid == parent {
                other.signals.send(signal::SIGCHLD)
            }
            if other.pid != 0 && other.parent == pid {
                other.parent = 1
            }
        }
    }
    fn wait(
        &mut self,
        i: usize,
        target: usize,
        status: usize,
        flags: usize,
        usage: usize,
    ) -> Result<usize, isize> {
        if flags & !11 != 0 {
            return Err(Errno::EINVAL.as_isize());
        }
        let mut exists = false;
        let t = &self.tasks[i];
        for (n, child) in self.tasks.iter().enumerate() {
            if child.pid == 0 || child.parent != t.pid {
                continue;
            }
            if !match target as i32 {
                -1 => true,
                0 => child.group == t.group,
                v if v < 0 => child.group == v.unsigned_abs() as usize,
                v => child.pid == v as usize,
            } {
                continue;
            }
            exists = true;
            if let Some(code) = child.zombie {
                let pid = child.pid;
                if status != 0 {
                    self.tasks[i].vm.put(status, &(code as u32).to_le_bytes())?
                }
                if usage != 0 {
                    self.tasks[i].vm.put(usage, &[0; 144])?
                }
                self.tasks[n].pid = 0;
                return Ok(pid);
            }
        }
        if !exists {
            Err(Errno::ECHILD.as_isize())
        } else if flags & 1 != 0 {
            Ok(0)
        } else {
            Err(BLOCK)
        }
    }
    fn send(&mut self, i: usize, target: i32, sig: usize) -> Result<usize, isize> {
        if sig > 64 {
            return Err(Errno::EINVAL.as_isize());
        }
        let group = self.tasks[i].group;
        let mut found = false;
        for t in &mut self.tasks {
            if t.live()
                && match target {
                    0 => t.group == group,
                    -1 => t.pid != 1,
                    v if v < 0 => t.group == v.unsigned_abs() as usize,
                    v => t.pid == v as usize,
                }
            {
                t.signals.send(sig);
                found = true;
            }
        }
        if found {
            Ok(0)
        } else {
            Err(Errno::ESRCH.as_isize())
        }
    }
    fn step(&mut self, i: usize) {
        let t = &mut self.tasks[i];
        t.vm.activate();
        let s = &mut t.state;
        if let Some(sig) = s.signals.deliver(&mut s.ctx, &mut s.blocked) {
            self.finish(i, sig);
            return;
        }
        if !s.blocked {
            // SAFETY: `fs` is zero or the user address the task set.
            unsafe { processor::set_user_tls(s.fs as u64) };
            // SAFETY: the selected task owns its active page tables and saved register frame.
            let tick = unsafe { entry::enter(&mut s.ctx) };
            // SAFETY: the kernel does not address memory through `FS`.
            unsafe { processor::set_user_tls(0) };
            if tick != 0 {
                self.ticks += 1;
                if s.reg.preempt(&mut t.vm, &mut s.ctx.regs[13]).is_err() {
                    self.finish(i, signal::SIGSEGV)
                }
                return;
            }
            s.calls += 1;
        }
        let args: [usize; 7] = s.ctx.regs[..7].try_into().unwrap();
        let [nr, a, b, c, d, ..] = args;
        let rc = match nr {
            x86_nr::SYS_EXIT | x86_nr::SYS_EXIT_GROUP => {
                self.finish(i, (a & 255) << 8);
                return;
            }
            x86_nr::SYS_CLONE..=x86_nr::SYS_VFORK => self.fork(i, args),
            x86_nr::SYS_EXECVE => match t.exec(&mut self.io, a, b, c) {
                Ok(()) => return,
                Err(e) => Err(e),
            },
            x86_nr::SYS_WAIT4 => self.wait(i, a, b, c, d),
            x86_nr::SYS_KILL | x86_nr::SYS_TKILL => self.send(i, a as i32, b),
            x86_nr::SYS_TGKILL => self.send(i, b as i32, c),
            x86_nr::SYS_RT_SIGRETURN => {
                if !s.signals.restore(&mut s.ctx) {
                    self.finish(i, signal::SIGSEGV)
                }
                return;
            }
            x86_nr::SYS_SETPGID => {
                let pid = if a == 0 { s.pid } else { a };
                if let Some(task) = self.tasks.iter_mut().find(|t| t.live() && t.pid == pid) {
                    task.group = if b == 0 { pid } else { b };
                    Ok(0)
                } else {
                    Err(Errno::ESRCH.as_isize())
                }
            }
            _ => t.call(&mut self.io, &self.clock, args),
        };
        let t = &mut self.tasks[i];
        t.blocked = rc == Err(BLOCK);
        if !t.blocked {
            t.ctx.regs[0] = rc.unwrap_or_else(|e| e as usize)
        }
    }
    fn launch(&mut self, exe: &[u8], loader: &[u8], args: &[&str], env: &[&str]) -> usize {
        for t in &mut self.tasks {
            t.state = State::fresh()
        }
        self.io.written = 0;
        self.io.foreground = 1;
        let root = &mut self.tasks[0];
        root.vm.activate();
        root.vm.reset();
        let (ip, sp) = elf::prepare(&mut root.vm, exe, loader, args, env).expect("ELF");
        root.pid = 1;
        root.ctx = Context::new(ip, sp);
        loop {
            if self.io.poll() {
                for t in &mut self.tasks {
                    if t.live() && t.group == self.io.foreground {
                        t.signals.send(signal::SIGINT)
                    }
                }
            }
            for i in 0..SLOTS {
                if !self.tasks[i].live() {
                    continue;
                }
                self.io.sync(&self.tasks);
                self.step(i);
                if let Some(status) = self.tasks[0].zombie {
                    return status;
                }
            }
            if self.tasks.iter().all(|t| !t.live() || t.blocked) {
                if self.timer && self.ticks != 0 && !self.io.buffered() {
                    // SAFETY: the IDT and periodic APIC tick are installed before enabling interrupts.
                    unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack)) }
                } else {
                    for _ in 0..256 {
                        core::hint::spin_loop()
                    }
                }
            }
        }
    }
}
/// Installs CPU tables, starts the xAPIC timer, and runs the x86-64 scheduler forever.
///
/// # Safety
/// Must be called once after `ExitBootServices` on the sole CPU with interrupts masked.
pub(crate) unsafe fn run(screen: console::Screen, clock: Clock) -> ! {
    // SAFETY: the EFI handoff excludes other CPUs and interrupts at this point.
    unsafe { entry::install() };
    let mut scheduler = Scheduler {
        tasks: core::array::from_fn(|i| Task {
            // SAFETY: from_fn provides each physical task slot exactly once.
            vm: unsafe { Space::install(i) },
            state: State::fresh(),
        }),
        io: Io::new(screen, &clock),
        clock,
        next_pid: 2,
        timer: false,
        ticks: 0,
    };
    // SAFETY: the timer vector is installed and clock calibration is complete.
    scheduler.timer = unsafe { entry::timer(&scheduler.clock) };
    if !scheduler.timer {
        serial(b"FAILED: xAPIC timer required\r\n");
        halt()
    }
    serial(b"xAPIC timer enabled\r\n");
    #[cfg(feature = "disk-root")]
    {
        scheduler.io.interactive = true;
        scheduler.io.screen.clear();
        loop {
            let shell = scheduler
                .io
                .files
                .executable("/bin/dash")
                .expect("root shell");
            let loader = scheduler
                .io
                .files
                .executable(elf::LOADER_PATH)
                .expect("root loader");
            scheduler
                .io
                .screen
                .print(b"Rusnux x86_64  |  SquashFS + writable overlay  |  /bin/dash\n");
            scheduler.launch(
                &shell,
                &loader,
                &["/bin/dash", "-i"],
                &[
                    "PS1=rusnux# ",
                    "PATH=/bin:/usr/bin:/sbin:/usr/sbin",
                    "HOME=/root",
                    "TERM=dumb",
                    "LC_ALL=C",
                ],
            );
            scheduler.io.files.sync().expect("save on exit");
            scheduler.io.screen.print(b"\nRestarting shell\n");
        }
    }
    #[cfg(not(feature = "disk-root"))]
    {
        let vm = &mut scheduler.tasks[0].vm;
        let mut header = [0u8; 64];
        header.copy_from_slice(&CASES[0].0[..64]);
        assert!(elf::valid_header(&header));
        assert!(elf::prepare(vm, &header, LOADER, &["truncated"], &[]).is_none());
        header[18] = 183;
        assert!(!elf::valid_header(&header));
        assert!(vm.user(BASE - 1, 2, false).is_none() && vm.user(END - 1, 2, false).is_none());
        vm.map(BASE, PAGE, 5).unwrap();
        assert!(vm.user(BASE, 1, false).is_some() && vm.user(BASE, 1, true).is_none());
        assert!(vm.user(BASE + PAGE - 1, 2, false).is_none());
        serial(b"ELF and user buffer checks passed\r\n");
        for &(exe, args, expected, status) in CASES {
            serial(b"\r\nEXEC ");
            serial(args[0].as_bytes());
            serial(b"\r\n");
            let rc = scheduler.launch(exe, LOADER, args, &[]);
            serial(b"\r\nwait status / calls ");
            hex(rc);
            hex(scheduler.tasks[0].calls);
            if rc != status << 8 || &scheduler.io.output[..scheduler.io.written] != expected {
                serial(b"FAILED\r\n");
                halt()
            }
            serial(b"PASS\r\n");
        }
        serial(b"Preemptions ");
        hex(scheduler.ticks);
        serial(b"\r\nx86_64 userspace PASSED\r\n");
        scheduler.io.interactive = true;
        scheduler.io.screen.clear();
        loop {
            scheduler
                .io
                .screen
                .print(b"Rusnux x86_64  |  TrixiePup 2606  |  dash\n");
            scheduler.launch(
                SHELL,
                LOADER,
                &["/bin/dash", "-i"],
                &["PS1=rusnux# ", "PATH=/bin:/usr/bin", "HOME=/", "TERM=dumb"],
            );
            scheduler.io.screen.print(b"\nRestarting shell\n");
        }
    }
}
