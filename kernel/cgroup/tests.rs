use super::*;

fn group(cg: &mut Cgroups, name: &str) -> u64 {
    cg.write(V2_ROOT, "cgroup.subtree_control", "+pids +cpu", 1)
        .unwrap();
    cg.mkdir(V2_ROOT, name).unwrap()
}

#[test]
fn pids_limit_counts_descendants() {
    let mut cg = Cgroups::new();
    cg.fork(0, 1);
    cg.fork(1, 2);
    let g = group(&mut cg, "app");
    cg.write(g, "cgroup.procs", "2\n", 1).unwrap();
    cg.write(g, "pids.max", "2", 1).unwrap();
    cg.can_fork(2).unwrap();
    cg.fork(2, 3);
    assert_eq!(cg.read(g, "pids.current").unwrap(), "2\n");
    assert_eq!(cg.can_fork(3), Err(Error::Limit));
    // The parent outside the group is not limited.
    cg.can_fork(1).unwrap();
    assert_eq!(cg.rmdir(V2_ROOT, "app"), Err(Error::Busy));
    cg.exit(2);
    cg.exit(3);
    cg.rmdir(V2_ROOT, "app").unwrap();
}

#[test]
fn freezer_and_cpu_quota_stop_scheduling() {
    let mut cg = Cgroups::new();
    cg.fork(0, 1);
    cg.fork(1, 2);
    let g = group(&mut cg, "bg");
    cg.write(g, "cgroup.procs", "2", 1).unwrap();
    cg.write(g, "cgroup.freeze", "1", 1).unwrap();
    assert!(!cg.runnable(2, 0));
    assert!(cg.runnable(1, 0));
    cg.write(g, "cgroup.freeze", "0", 1).unwrap();

    cg.write(g, "cpu.max", "10000 100000", 1).unwrap();
    cg.charge(2, 4_000_000, 100_000_000);
    assert!(cg.runnable(2, 100_000_000));
    cg.charge(2, 7_000_000, 107_000_000);
    assert!(!cg.runnable(2, 150_000_000));
    assert!(cg.runnable(2, 200_000_000));
    assert!(cg.read(g, "cpu.stat").unwrap().contains("nr_throttled 1\n"));
    assert!(cg.read(g, "cpu.stat").unwrap().contains("usage_usec 11000\n"));
}

#[test]
fn v1_takes_controllers_away_from_v2() {
    let mut cg = Cgroups::new();
    cg.fork(0, 1);
    let cpu = cg.mount_v1(CPU | CPUACCT).unwrap();
    assert_eq!(cg.mount_v1(CPU | CPUACCT), Ok(cpu));
    assert_eq!(cg.mount_v1(CPU), Err(Error::Busy));
    assert_eq!(cg.read(V2_ROOT, "cgroup.controllers").unwrap(), "pids\n");
    let fg = cg.mkdir(cpu, "fg").unwrap();
    cg.write(fg, "tasks", "0", 1).unwrap();
    assert_eq!(cg.proc_cgroup(1, V2_ROOT), "1:cpu,cpuacct:/fg\n0::/\n");
}

#[test]
fn namespaced_paths_and_attached_programs() {
    let mut cg = Cgroups::new();
    cg.fork(0, 1);
    let a = cg.mkdir(V2_ROOT, "a").unwrap();
    let b = cg.mkdir(a, "b").unwrap();
    cg.write(b, "cgroup.procs", "1", 1).unwrap();
    assert_eq!(cg.proc_cgroup(1, a), "0::/b\n");
    assert_eq!(cg.proc_cgroup(1, b), "0::/\n");
    assert_eq!(cg.attach_prog(a, 2, 7, true), Ok(None));
    assert_eq!(cg.attach_prog(b, 2, 9, false), Ok(None));
    assert_eq!(cg.effective_progs(b, 2), [9, 7]);
    assert_eq!(cg.detach_prog(b, 2, None), Ok(9));
}
