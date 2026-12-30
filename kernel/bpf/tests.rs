use alloc::vec;
use alloc::vec::Vec;

use crate::insn::*;
use crate::*;

struct NoEnv;
impl Env for NoEnv {
    fn uid_gid(&self) -> u64 {
        1000
    }
}

fn i(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
    Insn::new(code, dst, src, off, imm)
}

fn mov(dst: u8, imm: i32) -> Insn {
    i(ALU64 | MOV | K, dst, 0, 0, imm)
}

fn exit() -> Insn {
    i(JMP | EXIT, 0, 0, 0, 0)
}

fn check(prog: &[Insn]) -> Result<(), &'static str> {
    verify(prog, ProgType::SocketFilter, &|_| false).map_err(|e| e.reason)
}

#[test]
fn verifier_rejects_unsafe_shapes() {
    assert_eq!(check(&[exit()]), Err("read of uninitialised register"));
    assert_eq!(check(&[mov(0, 0)]), Err("falls off the end"));
    assert_eq!(check(&[mov(10, 0), exit()]), Err("frame pointer is read only"));
    assert_eq!(
        check(&[mov(0, 0), i(JMP | JA, 0, 0, -2, 0), exit()]),
        Err("backward jump")
    );
    assert_eq!(
        check(&[mov(0, 0), i(JMP | JA, 0, 0, 5, 0), exit()]),
        Err("jump out of range")
    );
    assert_eq!(
        check(&[mov(0, 0), i(ALU64 | DIV | K, 0, 0, 0, 0), exit()]),
        Err("division by zero")
    );
    assert_eq!(
        check(&[mov(0, 0), exit(), exit()]),
        Err("unreachable instruction")
    );
    // r0 is initialised on only one of the two paths.
    assert_eq!(
        check(&[i(JMP | JEQ | K, 1, 0, 1, 0), mov(0, 1), exit()]),
        Err("read of uninitialised register")
    );
}

#[test]
fn memory_access_is_bounds_checked_at_run_time() {
    let mut reg = Registry::new();
    let oob_stack = [i(LDX | MEM | DW, 0, 10, 0, 0), exit()];
    let ctx_write = [i(ST | MEM | W, 1, 0, 0, 1), mov(0, 1), exit()];
    let wild = [mov(2, 64), i(LDX | MEM | B, 0, 2, 0, 0), exit()];
    for prog in [&oob_stack[..], &ctx_write, &wild] {
        assert!(check(prog).is_ok());
        assert!(run(prog, &[0; CTX_SIZE], &[], &mut reg, &mut NoEnv).is_err());
    }
}

#[test]
fn counts_into_a_map_and_filters_packets() {
    let mut reg = Registry::new();
    let map = reg.create_map(Map::new(2, 4, 8, 1).unwrap()).unwrap();
    // count[0] += 1; return first packet byte == 'x' ? 0 : 1
    let prog = vec![
        i(ALU64 | MOV | X, 6, 1, 0, 0),
        i(ST | MEM | W, 10, 0, -4, 0),
        i(ALU64 | MOV | X, 2, 10, 0, 0),
        i(ALU64 | ADD | K, 2, 0, 0, -4),
        i(LD_IMM64, 1, PSEUDO_MAP_FD, 0, 3),
        i(0, 0, 0, 0, 0),
        i(JMP | CALL, 0, 0, 0, FN_MAP_LOOKUP_ELEM),
        i(JMP | JEQ | K, 0, 0, 2, 0),
        mov(1, 1),
        i(STX | XADD | DW, 0, 1, 0, 0),
        i(LD | ABS | B, 0, 0, 0, 0),
        i(JMP | JEQ | K, 0, 0, 2, i32::from(b'x')),
        mov(0, 1),
        exit(),
        mov(0, 0),
        exit(),
    ];
    let id = reg
        .load_program(ProgType::SocketFilter, prog, &|fd| (fd == 3).then_some(map))
        .unwrap();
    assert_eq!(reg.run(id, &[0; CTX_SIZE], b"abc", &mut NoEnv), 1);
    assert_eq!(reg.run(id, &[0; CTX_SIZE], b"xyz", &mut NoEnv), 0);
    let value: Vec<u8> = reg.map_mut(map).unwrap().value_mut(&[0; 4]).unwrap().clone();
    assert_eq!(value, 2u64.to_le_bytes());

    // The program keeps its map alive after the descriptor is closed.
    reg.put(ObjRef::Map(map));
    assert!(reg.map(map).is_some());
    reg.put(ObjRef::Prog(id));
    assert!(reg.map(map).is_none());
}

#[test]
fn hash_map_semantics() {
    let mut map = Map::new(1, 4, 4, 2).unwrap();
    assert_eq!(map.update(b"aaaa", b"0001", BPF_EXIST), Err(BpfError::NotFound));
    map.update(b"aaaa", b"0001", BPF_NOEXIST).unwrap();
    assert_eq!(map.update(b"aaaa", b"0002", BPF_NOEXIST), Err(BpfError::Exists));
    map.update(b"bbbb", b"0002", BPF_ANY).unwrap();
    assert_eq!(map.update(b"cccc", b"0003", BPF_ANY), Err(BpfError::TooBig));
    assert_eq!(map.next_key(None).unwrap(), b"aaaa");
    assert_eq!(map.next_key(Some(b"aaaa")).unwrap(), b"bbbb");
    assert_eq!(map.next_key(Some(b"bbbb")), Err(BpfError::NotFound));
    map.delete(b"aaaa").unwrap();
    assert_eq!(map.delete(b"aaaa"), Err(BpfError::NotFound));
    assert_eq!(Map::new(1, 4, 4096, 4096).unwrap_err(), BpfError::TooBig);
}
