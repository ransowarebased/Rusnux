//! Reference-counted maps and programs. Ids are never reused, so a stale
//! reference can only miss.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::insn::{Insn, LD_IMM64, PSEUDO_MAP_FD};
use crate::map::{Map, MapStore};
use crate::{run, verify, BpfError, Env, ProgType, VerifyError};

const MAX_MAPS: usize = 64;
const MAX_PROGS: usize = 64;

/// Handle to a registry object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjRef {
    /// A map id.
    Map(u32),
    /// A program id.
    Prog(u32),
}

/// A verified program.
#[derive(Debug)]
pub struct Program {
    /// Program type it was verified for.
    pub ptype: ProgType,
    insns: Arc<[Insn]>,
    maps: Vec<u32>,
}

/// Owner of every loaded object.
#[derive(Debug, Default)]
pub struct Registry {
    maps: BTreeMap<u32, (usize, Map)>,
    progs: BTreeMap<u32, (usize, Program)>,
    last_id: u32,
}

impl Registry {
    /// Empty registry.
    pub const fn new() -> Self {
        Self {
            maps: BTreeMap::new(),
            progs: BTreeMap::new(),
            last_id: 0,
        }
    }

    fn next_id(&mut self) -> Result<u32, BpfError> {
        self.last_id = self.last_id.checked_add(1).ok_or(BpfError::NoMemory)?;
        Ok(self.last_id)
    }

    /// Adds a map holding one reference.
    pub fn create_map(&mut self, map: Map) -> Result<u32, BpfError> {
        if self.maps.len() >= MAX_MAPS {
            return Err(BpfError::NoMemory);
        }
        let id = self.next_id()?;
        self.maps.insert(id, (1, map));
        Ok(id)
    }

    /// Looks up a map.
    pub fn map(&self, id: u32) -> Option<&Map> {
        self.maps.get(&id).map(|(_, m)| m)
    }

    /// Looks up a map for modification.
    pub fn map_mut(&mut self, id: u32) -> Option<&mut Map> {
        self.maps.get_mut(&id).map(|(_, m)| m)
    }

    /// Looks up a program.
    pub fn program(&self, id: u32) -> Option<&Program> {
        self.progs.get(&id).map(|(_, p)| p)
    }

    /// Verifies and stores a program holding one reference.
    ///
    /// `map_of_fd` translates the caller's map descriptors into map ids.
    pub fn load_program(
        &mut self,
        ptype: ProgType,
        mut insns: Vec<Insn>,
        map_of_fd: &dyn Fn(i32) -> Option<u32>,
    ) -> Result<u32, Result<BpfError, VerifyError>> {
        verify(&insns, ptype, &|fd| {
            map_of_fd(fd).is_some_and(|id| self.maps.contains_key(&id))
        })
        .map_err(Err)?;
        if self.progs.len() >= MAX_PROGS {
            return Err(Ok(BpfError::NoMemory));
        }
        let mut used = Vec::new();
        for insn in &mut insns {
            if insn.code == LD_IMM64 && insn.src == PSEUDO_MAP_FD {
                let id = map_of_fd(insn.imm).ok_or(Ok(BpfError::Invalid))?;
                insn.imm = i32::try_from(id).map_err(|_| Ok(BpfError::NoMemory))?;
                if !used.contains(&id) {
                    used.push(id);
                }
            }
        }
        let id = self.next_id().map_err(Ok)?;
        for map in &used {
            self.get(ObjRef::Map(*map));
        }
        let program = Program {
            ptype,
            insns: insns.into(),
            maps: used,
        };
        self.progs.insert(id, (1, program));
        Ok(id)
    }

    /// Takes a reference. Returns `false` if the object is gone.
    pub fn get(&mut self, obj: ObjRef) -> bool {
        let refs = match obj {
            ObjRef::Map(id) => self.maps.get_mut(&id).map(|e| &mut e.0),
            ObjRef::Prog(id) => self.progs.get_mut(&id).map(|e| &mut e.0),
        };
        refs.map(|r| *r += 1).is_some()
    }

    /// Drops a reference, freeing the object with the last one.
    pub fn put(&mut self, obj: ObjRef) {
        match obj {
            ObjRef::Map(id) => {
                if let Some(entry) = self.maps.get_mut(&id) {
                    entry.0 -= 1;
                    if entry.0 == 0 {
                        self.maps.remove(&id);
                    }
                }
            }
            ObjRef::Prog(id) => {
                let Some(entry) = self.progs.get_mut(&id) else {
                    return;
                };
                entry.0 -= 1;
                if entry.0 == 0 {
                    let used = self
                        .progs
                        .remove(&id)
                        .map(|(_, p)| p.maps)
                        .unwrap_or_default();
                    for map in used {
                        self.put(ObjRef::Map(map));
                    }
                }
            }
        }
    }

    /// Runs program `id`. A missing or faulting program yields `0`.
    pub fn run(&mut self, id: u32, ctx: &[u8], packet: &[u8], env: &mut dyn Env) -> u64 {
        let Some((_, program)) = self.progs.get(&id) else {
            return 0;
        };
        let insns = Arc::clone(&program.insns);
        run(&insns, ctx, packet, self, env).unwrap_or(0)
    }
}

impl MapStore for Registry {
    fn sizes(&self, id: u32) -> Option<(usize, usize)> {
        self.map(id).map(|m| (m.key_size(), m.value_size()))
    }

    fn value_mut(&mut self, id: u32, key: &[u8]) -> Option<&mut Vec<u8>> {
        self.map_mut(id)?.value_mut(key)
    }

    fn update(&mut self, id: u32, key: &[u8], value: &[u8], flags: u64) -> Result<(), BpfError> {
        self.map_mut(id)
            .ok_or(BpfError::NotFound)?
            .update(key, value, flags)
    }

    fn delete(&mut self, id: u32, key: &[u8]) -> Result<(), BpfError> {
        self.map_mut(id).ok_or(BpfError::NotFound)?.delete(key)
    }
}
