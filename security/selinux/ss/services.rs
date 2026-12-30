//! Numeric security-server operations.
use super::avtab::{RULE_CHANGE, RULE_MEMBER, RULE_TRANSITION};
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

    fn class_name(&self, id: u32) -> Option<&str> {
        self.names
            .classes
            .iter()
            .find(|(_, &v)| v == id)
            .map(|(name, _)| name.as_str())
    }

    fn is_socket_class(&self, id: u32) -> bool {
        self.class_name(id)
            .is_some_and(|name| name == "socket" || name.ends_with("_socket"))
    }

    /// Names behind the bits of an access vector, for audit messages.
    pub(in crate::selinux) fn av_names(&self, class: u16, av: u32) -> (String, Vec<String>) {
        let id = u32::from(class);
        let name = String::from(self.class_name(id).unwrap_or("?"));
        let mut perms: Vec<(u32, &String)> = self.classes.get(&id).map_or_else(Vec::new, |c| {
            c.permissions
                .iter()
                .filter(|(_, &bit)| av & bit != 0)
                .map(|(n, &bit)| (bit, n))
                .collect()
        });
        perms.sort_unstable();
        (name, perms.into_iter().map(|(_, n)| n.clone()).collect())
    }

    pub(in crate::selinux) fn class_names(&self) -> impl Iterator<Item = &str> {
        self.names.classes.keys().map(String::as_str)
    }

    pub(in crate::selinux) fn permission_names(
        &self,
        class: &str,
    ) -> Option<impl Iterator<Item = &str>> {
        let id = self.names.classes.get(class)?;
        Some(self.classes.get(id)?.permissions.keys().map(String::as_str))
    }

    pub(in crate::selinux) fn capability(&self, bit: u32) -> bool {
        self.capabilities.has(bit)
    }

    pub(in crate::selinux) fn fs_use(&mut self, fstype: &str) -> Option<(u32, u32)> {
        let (_, behavior, context) = self.fs_use.iter().find(|(n, _, _)| n == fstype)?;
        let behavior = *behavior;
        let context = context.clone();
        Some((behavior, self.intern(context).ok()?))
    }

    pub(in crate::selinux) fn genfs(&mut self, fstype: &str, path: &str, class: u16) -> Option<u32> {
        let context = self
            .genfs
            .iter()
            .filter(|g| {
                g.fstype == fstype
                    && path.starts_with(g.path.as_str())
                    && (g.class == 0 || g.class == u32::from(class))
            })
            .max_by_key(|g| g.path.len())?
            .context
            .clone();
        self.intern(context).ok()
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
        self.compute_sid(ssid, tsid, id, name, RULE_TRANSITION)
    }

    /// `type_member` and `type_change` labels, used by selinuxfs.
    pub(in crate::selinux) fn member_or_change(
        &mut self,
        ssid: u32,
        tsid: u32,
        id: u16,
        member: bool,
    ) -> Result<u32> {
        let kind = if member { RULE_MEMBER } else { RULE_CHANGE };
        self.compute_sid(ssid, tsid, id, None, kind)
    }

    fn compute_sid(
        &mut self,
        ssid: u32,
        tsid: u32,
        id: u16,
        name: Option<&str>,
        kind: u16,
    ) -> Result<u32> {
        let s = self.sids.get(&ssid).ok_or(InvalidValue)?;
        let t = self.sids.get(&tsid).ok_or(InvalidValue)?;
        let class = u32::from(id);
        let [user, role, range, ty] = self.classes.get(&class).ok_or(InvalidValue)?.defaults;
        let process = self.class_id("process") == Some(id);
        // `security_compute_sid` gives sockets the source's role, type and
        // range, like processes.
        let process = process || self.is_socket_class(class);
        let member = kind == RULE_MEMBER;
        let user = if user == 2 || (user == 0 && member) {
            t.user
        } else {
            s.user
        };
        let role = self
            .role_transitions
            .get(&(s.role, t.ty, class))
            .filter(|_| kind == RULE_TRANSITION)
            .copied()
            .unwrap_or(match role {
                1 => s.role,
                2 => t.role,
                _ if process => s.role,
                _ => 1,
            });
        let ty = self
            .transition_type(s.ty, t.ty, id, name, kind)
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
        let range = if let Some(r) = self
            .ranges
            .get(&(s.ty, t.ty, class))
            .filter(|_| kind == RULE_TRANSITION)
        {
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
