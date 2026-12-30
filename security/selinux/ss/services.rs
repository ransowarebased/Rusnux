//! Numeric security-server operations.
use super::*;

impl Policy {
    pub(in crate::selinux) fn class_id(&self, name: &str) -> Option<u16> {
        self.names.classes.get(name).map(|&id| id as u16)
    }
    pub(in crate::selinux) fn permission(&self, class: u16, name: &str) -> Option<u32> {
        self.classes
            .get(&u32::from(class))?
            .permissions
            .get(name)
            .copied()
    }
    pub(in crate::selinux) fn compute(&self, ssid: u32, tsid: u32, id: u16) -> Option<Decision> {
        let class = self.classes.get(&u32::from(id))?;
        let mut s = self.sids.get(&ssid)?.clone();
        let mut t = self.sids.get(&tsid)?.clone();
        let mut av = self.access_vector(&s, &t, id, class);
        // A bounded domain cannot exceed the rights of its parent.
        for _ in 0..32 {
            let parent = self.types.get(&s.ty)?.1;
            if parent == 0 {
                return Some(av);
            }
            s.ty = parent;
            let target = self.types.get(&t.ty)?.1;
            if target != 0 {
                t.ty = target;
            }
            av.allowed &= self.access_vector(&s, &t, id, class).allowed;
        }
        None
    }

    pub(in crate::selinux) fn validate_transition(
        &self,
        old: u32,
        new: u32,
        task: u32,
        id: u16,
    ) -> Result<()> {
        let class = self.classes.get(&u32::from(id)).ok_or(InvalidValue)?;
        let s = self.sids.get(&old).ok_or(InvalidValue)?;
        let t = self.sids.get(&new).ok_or(InvalidValue)?;
        let actor = self.sids.get(&task).ok_or(InvalidValue)?;
        if class
            .validate
            .iter()
            .all(|rule| self.satisfies(rule, s, t, Some(actor)))
        {
            Ok(())
        } else {
            Err(SelinuxError::AccessDenied)
        }
    }

    pub(in crate::selinux) fn transition(
        &mut self,
        ssid: u32,
        tsid: u32,
        id: u16,
        name: Option<&str>,
    ) -> Result<u32> {
        let s = self.sids.get(&ssid).ok_or(InvalidValue)?;
        let t = self.sids.get(&tsid).ok_or(InvalidValue)?;
        let class = u32::from(id);
        let [user, role, range, ty] = self.classes.get(&class).ok_or(InvalidValue)?.defaults;
        let process = self.class_id("process") == Some(id);
        let user = if user == 2 { t.user } else { s.user };
        let role = self
            .role_transitions
            .get(&(s.role, t.ty, class))
            .copied()
            .unwrap_or(match role {
                1 => s.role,
                2 => t.role,
                _ if process => s.role,
                _ => 1,
            });
        let ty = self
            .transition_type(s.ty, t.ty, id, name)
            .unwrap_or(match ty {
                1 => s.ty,
                2 => t.ty,
                _ if process => s.ty,
                _ => t.ty,
            });
        let single = |l: &Level| Range {
            low: l.clone(),
            high: l.clone(),
        };
        let range = if let Some(r) = self.ranges.get(&(s.ty, t.ty, class)) {
            r.clone()
        } else {
            match range {
                0 if process => s.range.clone(),
                0 | 1 => single(&s.range.low),
                2 => single(&s.range.high),
                3 => s.range.clone(),
                4 => single(&t.range.low),
                5 => single(&t.range.high),
                6 => t.range.clone(),
                _ => return Err(InvalidValue),
            }
        };
        let ctx = Context {
            user,
            role,
            ty,
            range,
        };
        valid(self.valid_context(&ctx))?;
        self.intern(ctx)
    }
}
