# Namespaces, cgroups, BPF and their socket hooks

| Area | Code |
| --- | --- |
| Namespaces, `unshare`, `setns` | `kernel/nsproxy.rs`, `fs/proc/namespaces.rs` |
| `mount`, `umount2` | `fs/namespace.rs` |
| cgroup hierarchy / filesystem | `kernel/cgroup/cgroup.rs` |
| BPF verifier, maps, interpreter | `kernel/bpf/{verifier,map,core}.rs` |
| BPF system call, bpffs, cgroup programs | `kernel/bpf/{syscall,inode,cgroup}.rs` |
| Socket filters | `net/core/filter.rs` |

Tests:

```powershell
cargo test -p rusnux-bpf -p rusnux-cgroup --target x86_64-pc-windows-msvc
```

```powershell
.\scripts\build.ps1; python tools/testing/selftests/containers/run.py
```

## Implemented

- mnt, uts, ipc, net, pid and cgroup namespaces through `clone`, `unshare`,
  `setns` and `/proc/<pid>/ns/`.
- `mount` of proc, sysfs, devtmpfs, tmpfs, bpf, cgroup and cgroup2, bind mounts
  and read-only mounts.
- cgroup2 with `cpu` and `pids`, `cgroup.freeze`; cgroup v1 `cpu`, `cpuacct`,
  `freezer`, `pids`.
- `bpf(2)`: hash and array maps, pinning, socket filter and cgroup skb/sock
  programs, attach, detach and test run.

## Not implemented

- User namespaces. Privileged operations require effective uid 0; capabilities
  are not consulted.
- Memory, cpuset and io controllers, and cpu shares/weight.
- BPF JIT, BTF, other map and program types. `xt_bpf` needs netfilter.
- Network namespaces only separate `AF_INET` ports and abstract `AF_UNIX`
  names; netlink still reports the same interfaces.
- `AF_INET` is loopback only. Programs see the transport payload, without IP
  headers, and ingress and socket filters apply to datagrams only.
- Mounts never propagate; `MS_REMOUNT` and `MS_MOVE` are rejected.

## Known kernel limitation

`nanosleep` waits inside the kernel without yielding when entered through SVC
(`on_svc` clears `unwind_on_exit` for the whole syscall), so a sleeping process
keeps others off the CPU. The selftest waits in EL0 for this reason.
