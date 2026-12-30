//! The sorted AV table is indexed by (source type, target type, class).
use super::conditional::RULE_CONDITIONAL;
use super::*;

pub(super) const RULE_TRANSITION: u16 = 16;
pub(super) const RULE_MEMBER: u16 = 32;
pub(super) const RULE_CHANGE: u16 = 64;

impl Policy {
    fn rules_for(&self, s: u32, t: u32, class: u16) -> impl Iterator<Item = &Rule> {
        let key = (s as u16, t as u16, class);
        let i = self.avtab.partition_point(|r| r.key() < key);
        self.avtab[i..].iter().take_while(move |r| r.key() == key)
    }

    pub(super) fn transition_type(
        &self,
        s: u32,
        t: u32,
        class: u16,
        name: Option<&str>,
        kind: u16,
    ) -> Option<u32> {
        if let Some(name) = name {
            for (key, target, c, sources, ty) in &self.filenames {
                if key == name && *target == t && *c == u32::from(class) && sources.has(s - 1) {
                    return Some(*ty);
                }
            }
        }
        self.rules_for(s, t, class)
            .find(|r| r.kind & !RULE_CONDITIONAL == kind)
            .map(|r| r.data)
    }

    pub(super) fn access_vector(
        &self,
        s: &Context,
        t: &Context,
        id: u16,
        class: &Class,
    ) -> Decision {
        let mut av = Decision {
            auditdeny: u32::MAX,
            permissive: self.permissive.has(s.ty),
            ..Decision::default()
        };
        for a in self.attrs[s.ty as usize - 1].bits() {
            for b in self.attrs[t.ty as usize - 1].bits() {
                for rule in self.rules_for(a + 1, b + 1, id) {
                    match rule.kind & !RULE_CONDITIONAL {
                        1 => av.allowed |= rule.data,
                        2 => av.auditallow |= rule.data,
                        4 => av.auditdeny &= rule.data,
                        _ => (),
                    }
                }
            }
        }
        for rule in &class.constraints {
            if av.allowed & rule.mask != 0 && !self.satisfies(rule, s, t, None) {
                av.allowed &= !rule.mask;
            }
        }
        if s.role != t.role
            && self.names.classes.get("process") == Some(&u32::from(id))
            && !self.role_allow.contains(&(s.role, t.role))
        {
            for perm in ["transition", "dyntransition"] {
                if let Some(mask) = class.permissions.get(perm) {
                    av.allowed &= !mask;
                }
            }
        }
        av
    }
}
