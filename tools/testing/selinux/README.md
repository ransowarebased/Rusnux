# SELinux tests

## Enforcement from userspace

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\testing\run-selinux.ps1
```

`e2e.rs` is a static `/init` that loads `e2e.30` through selinuxfs and then
`exec`s itself into the confined domain `app_t`. Every case runs in enforcing
and in permissive mode. [`run.py`](run.py) checks each `errno` and each `avc:`
record on the serial console, on GICv2 and GICv3.

The run then repeats twice with one rule of the policy changed by a boolean, and
requires the check to fail on exactly that case:

- `extra-allow` adds a rule, so the forbidden read is no longer refused;
- `drop-allow` removes a rule, so a permitted write is refused.

The logs are left in `out/selinux-e2e/`.

`mount` and `ptrace` only have their permission checks: a permitted call returns
`ENOSYS`.

## A device's policy

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
```

```powershell
python tools\testing\selinux\run.py --stock <path to precompiled_sepolicy>
```

This loads an Android policy, moves `/init` into its `shell` domain, enforces and
checks one allowed access and three refused ones. The policy stays outside the
repository: take it from the device's stock firmware.

## Rebuilding the policies

The binaries are committed because `secilc` does not run on Windows. On Linux:

```sh
secilc -M true -U deny -c 30 -o e2e.30 e2e.cil
secilc -M true -c 30 -o policy.30 test.cil
```

`policy.30` belongs to the host unit tests (`cargo test -p rusnux-security
--target x86_64-pc-windows-msvc`) and to the in-kernel selftest.
