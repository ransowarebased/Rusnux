//! Text is confined to the xattr and selinuxfs boundaries.
use super::*;
use core::fmt::Write;

impl Bitmap {
    pub(super) fn set(&mut self, bit: u32) {
        let base = bit & !63;
        let mask = 1 << (bit % 64);
        match self.0.binary_search_by_key(&base, |v| v.0) {
            Ok(i) => self.0[i].1 |= mask,
            Err(i) => self.0.insert(i, (base, mask)),
        }
    }
}

fn lookup(names: &Names, key: Option<&str>) -> Result<u32> {
    names
        .get(key.ok_or(InvalidValue)?)
        .copied()
        .ok_or(InvalidValue)
}

fn symbol(names: &Names, id: u32) -> Result<&str> {
    names
        .iter()
        .find(|(_, v)| **v == id)
        .map(|(k, _)| k.as_str())
        .ok_or(InvalidValue)
}

impl Policy {
    pub(super) fn valid_context(&self, c: &Context) -> bool {
        let Some(user) = self.users.get(&c.user) else {
            return false;
        };
        let Some(role) = self.roles.get(&c.role) else {
            return false;
        };
        if !matches!(self.types.get(&c.ty), Some((false, _))) {
            return false;
        }
        let object = c.role == 1;
        if !object && !(user.roles.has(c.role - 1) && role.types.has(c.ty - 1)) {
            return false;
        }
        if !self.mls {
            return true;
        }
        let Range { low, high } = &c.range;
        let level_ok = |l: &Level| {
            self.levels
                .get(&l.sensitivity)
                .is_some_and(|cats| cats.contains(&l.cats))
        };
        level_ok(low)
            && level_ok(high)
            && high.dominates(low)
            && (object || (low.dominates(&user.range.low) && user.range.high.dominates(high)))
    }

    fn parse_level(&self, text: &str) -> Result<Level> {
        let mut parts = text.splitn(2, ':');
        let sensitivity = lookup(&self.names.sensitivities, parts.next())?;
        let mut cats = Bitmap::default();
        if let Some(list) = parts.next() {
            for part in list.split(',') {
                let (lo, hi) = part.split_once('.').unwrap_or((part, part));
                let first = lookup(&self.names.categories, Some(lo))?;
                let last = lookup(&self.names.categories, Some(hi))?;
                valid(first <= last)?;
                for bit in first - 1..last {
                    cats.set(bit);
                }
            }
        }
        Ok(Level { sensitivity, cats })
    }

    pub(super) fn parse_context(&self, bytes: &[u8]) -> Result<Context> {
        valid(bytes.len() <= SELINUX_MAX_CONTEXT_LEN)?;
        let text = core::str::from_utf8(bytes.strip_suffix(&[0]).unwrap_or(bytes))
            .map_err(|_| InvalidValue)?;
        let mut fields = text.splitn(4, ':');
        let user = lookup(&self.names.users, fields.next())?;
        let role = lookup(&self.names.roles, fields.next())?;
        let ty = lookup(&self.names.types, fields.next())?;
        let range = match (self.mls, fields.next()) {
            (true, Some(range)) => {
                let (lo, hi) = range.split_once('-').unwrap_or((range, range));
                Range {
                    low: self.parse_level(lo)?,
                    high: self.parse_level(hi)?,
                }
            }
            (false, None) => Range::default(),
            _ => return Err(InvalidValue),
        };
        let ctx = Context {
            user,
            role,
            ty,
            range,
        };
        valid(self.valid_context(&ctx))?;
        Ok(ctx)
    }

    fn format_level(&self, l: &Level, out: &mut String) -> Result<()> {
        out.push_str(symbol(&self.names.sensitivities, l.sensitivity)?);
        let mut cats = l.cats.bits().peekable();
        let mut sep = ':';
        while let Some(first) = cats.next() {
            out.push(sep);
            sep = ',';
            out.push_str(symbol(&self.names.categories, first + 1)?);
            let mut last = first;
            while cats.peek() == Some(&(last + 1)) {
                last += 1;
                cats.next();
            }
            if first != last {
                out.push('.');
                out.push_str(symbol(&self.names.categories, last + 1)?);
            }
        }
        Ok(())
    }

    pub(in crate::selinux) fn label(&self, sid: u32) -> Result<Vec<u8>> {
        let c = self.sids.get(&sid).ok_or(InvalidValue)?;
        let mut out = String::new();
        write!(
            out,
            "{}:{}:{}",
            symbol(&self.names.users, c.user)?,
            symbol(&self.names.roles, c.role)?,
            symbol(&self.names.types, c.ty)?
        )
        .map_err(|_| InvalidValue)?;
        if self.mls {
            out.push(':');
            self.format_level(&c.range.low, &mut out)?;
            if c.range.low != c.range.high {
                out.push('-');
                self.format_level(&c.range.high, &mut out)?;
            }
        }
        out.push('\0');
        valid(out.len() <= SELINUX_MAX_CONTEXT_LEN)?;
        Ok(out.into_bytes())
    }
}
