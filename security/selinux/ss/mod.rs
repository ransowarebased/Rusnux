//! Security server. Policy symbols are one-based. Role/type bitmaps are
//! zero-based, except for the per-domain permissive map (indexed by type ID).
mod avtab;
mod conditional;
mod constraint;
mod context;
pub(super) mod header;
mod policydb;
mod services;
mod sidtab;
pub(super) mod status;

use super::{SelinuxError, SelinuxError::InvalidValue, SELINUX_MAX_CONTEXT_LEN};
use alloc::{collections::BTreeMap, string::String, vec::Vec};

type Result<T> = core::result::Result<T, SelinuxError>;
type Names = BTreeMap<String, u32>;
pub(crate) const FIRST_DYNAMIC: u32 = 128;

#[derive(Clone, Default, PartialEq, Eq)]
struct Bitmap(Vec<(u32, u64)>);

impl Bitmap {
    fn has(&self, bit: u32) -> bool {
        self.0
            .binary_search_by_key(&(bit & !63), |v| v.0)
            .is_ok_and(|n| self.0[n].1 & (1 << (bit % 64)) != 0)
    }

    fn bits(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().flat_map(|&(base, mut word)| {
            core::iter::from_fn(move || {
                if word == 0 {
                    return None;
                }
                let n = word.trailing_zeros();
                word &= word - 1;
                Some(base + n)
            })
        })
    }

    fn contains(&self, other: &Self) -> bool {
        other.0.iter().all(|&(base, word)| {
            self.0
                .binary_search_by_key(&base, |v| v.0)
                .is_ok_and(|i| self.0[i].1 & word == word)
        })
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Level {
    sensitivity: u32,
    cats: Bitmap,
}
impl Level {
    fn dominates(&self, other: &Self) -> bool {
        self.sensitivity >= other.sensitivity && self.cats.contains(&other.cats)
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Range {
    low: Level,
    high: Level,
}

#[derive(Clone, PartialEq, Eq)]
struct Context {
    user: u32,
    role: u32,
    ty: u32,
    range: Range,
}

struct Role {
    dominates: Bitmap,
    types: Bitmap,
}
struct User {
    roles: Bitmap,
    range: Range,
}

struct Term {
    kind: u32,
    attr: u32,
    op: u32,
    names: Bitmap,
}
struct Constraint {
    mask: u32,
    terms: Vec<Term>,
}
struct Class {
    permissions: Names,
    constraints: Vec<Constraint>,
    validate: Vec<Constraint>,
    defaults: [u32; 4],
}

#[derive(Default)]
struct Symbols {
    classes: Names,
    roles: Names,
    types: Names,
    users: Names,
    sensitivities: Names,
    categories: Names,
}

#[derive(Clone, Copy)]
struct Rule {
    source: u16,
    target: u16,
    class: u16,
    kind: u16,
    data: u32,
}
impl Rule {
    fn key(&self) -> (u16, u16, u16) {
        (self.source, self.target, self.class)
    }
}

/// Result of an access-vector computation, independent of global enforcement.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Permissions granted by the policy.
    pub allowed: u32,
    /// Successful operations selected for auditing.
    pub auditallow: u32,
    /// Unsuccessful operations selected for auditing.
    pub auditdeny: u32,
    /// Source type is marked permissive by policy.
    pub permissive: bool,
}

/// One `genfscon` entry. `class == 0` applies to every class.
struct Genfs {
    fstype: String,
    path: String,
    class: u32,
    context: Context,
}

#[derive(Default)]
pub(super) struct Policy {
    capabilities: Bitmap,
    booleans: BTreeMap<u32, conditional::Boolean>,
    conds: Vec<conditional::Cond>,
    fs_use: Vec<(String, u32, Context)>,
    genfs: Vec<Genfs>,
    mls: bool,
    names: Symbols,
    users: BTreeMap<u32, User>,
    roles: BTreeMap<u32, Role>,
    types: BTreeMap<u32, (bool, u32)>,
    levels: BTreeMap<u32, Bitmap>,
    classes: BTreeMap<u32, Class>,
    permissive: Bitmap,
    attrs: Vec<Bitmap>,
    avtab: Vec<Rule>,
    sids: BTreeMap<u32, Context>,
    role_transitions: BTreeMap<(u32, u32, u32), u32>,
    role_allow: Vec<(u32, u32)>,
    ranges: BTreeMap<(u32, u32, u32), Range>,
    filenames: Vec<(String, u32, u32, Bitmap, u32)>,
}

fn valid(test: bool) -> Result<()> {
    if test {
        Ok(())
    } else {
        Err(InvalidValue)
    }
}

fn insert<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, value: V) -> Result<()> {
    valid(map.insert(key, value).is_none())
}
