//! Little-endian kernel policydb format. No seeking for magic values inside
//! the payload. Every section must end where the next section begins.
use super::conditional::{Boolean, Cond};
use super::*;
use crate::selinux::{PolicydbSummary, POLICYDB_EXT_HEADER_LEN};

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (v, tail) = self
            .0
            .split_at_checked(n)
            .ok_or(SelinuxError::TruncatedPolicy)?;
        self.0 = tail;
        Ok(v)
    }
    fn word(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn short(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn words<const N: usize>(&mut self) -> Result<[u32; N]> {
        let mut a = [0; N];
        for x in &mut a {
            *x = self.word()?;
        }
        Ok(a)
    }
    fn name(&mut self, n: u32) -> Result<String> {
        valid((1..=4096).contains(&n))?;
        let s = core::str::from_utf8(self.take(n as usize)?).map_err(|_| InvalidValue)?;
        valid(!s.contains('\0'))?;
        Ok(String::from(s))
    }
    fn string(&mut self) -> Result<String> {
        let n = self.word()?;
        self.name(n)
    }
    fn bitmap(&mut self) -> Result<Bitmap> {
        let [width, high, n] = self.words()?;
        valid(width == 64 && high % 64 == 0 && high <= 65536 && n <= high / 64)?;
        let mut map = Bitmap::default();
        let mut end = 0;
        for _ in 0..n {
            let [start, lo, hi] = self.words()?;
            valid(start >= end && start < high && start % 64 == 0 && lo | hi != 0)?;
            end = start + 64;
            map.0.push((start, u64::from(lo) | (u64::from(hi) << 32)));
        }
        valid(end == high)?;
        Ok(map)
    }
    fn level(&mut self) -> Result<Level> {
        Ok(Level {
            sensitivity: self.word()?,
            cats: self.bitmap()?,
        })
    }
    fn range(&mut self) -> Result<Range> {
        let n = self.word()?;
        valid(n == 1 || n == 2)?;
        let l = self.word()?;
        let h = if n == 2 { self.word()? } else { l };
        let low = Level {
            sensitivity: l,
            cats: self.bitmap()?,
        };
        let high = if n == 2 {
            Level {
                sensitivity: h,
                cats: self.bitmap()?,
            }
        } else {
            low.clone()
        };
        valid(high.dominates(&low))?;
        Ok(Range { low, high })
    }
    fn context(&mut self) -> Result<Context> {
        let [user, role, ty] = self.words()?;
        Ok(Context {
            user,
            role,
            ty,
            range: self.range()?,
        })
    }
    fn table(&mut self) -> Result<(u32, u32)> {
        let [primary, count] = self.words()?;
        valid(primary <= 16384 && count <= 32768)?;
        Ok((primary, count))
    }
    fn permissions(&mut self, mut perms: Names, total: u32, count: u32) -> Result<Names> {
        valid(total <= 32 && count <= 32 && total == perms.len() as u32 + count)?;
        for _ in 0..count {
            let [len, id] = self.words()?;
            valid((1..=total).contains(&id) && !perms.values().any(|&p| p == 1 << (id - 1)))?;
            insert(
                &mut perms,
                self.name(len)?,
                1u32.checked_shl(id - 1).ok_or(InvalidValue)?,
            )?;
        }
        Ok(perms)
    }
    fn constraints(&mut self, count: u32) -> Result<Vec<Constraint>> {
        let mut result = Vec::new();
        for _ in 0..count {
            let [mask, n] = self.words()?;
            let mut terms = Vec::new();
            let mut depth = 0;
            for _ in 0..n {
                let [kind, attr, op] = self.words()?;
                let mut names = Bitmap::default();
                match kind {
                    1 => valid(depth >= 1)?,
                    2 | 3 => {
                        valid(depth >= 2)?;
                        depth -= 1;
                    }
                    4 | 5 => {
                        valid((1..=5).contains(&op))?;
                        if kind == 5 {
                            valid(matches!(attr & !24, 1 | 2 | 4) && op <= 2)?;
                            names = self.bitmap()?;
                            // v29+ includes the source-language type set.
                            self.bitmap()?;
                            self.bitmap()?;
                            self.word()?;
                        } else {
                            valid(matches!(attr, 1 | 2 | 4 | 32 | 64 | 128 | 256 | 512 | 1024))?;
                        }
                        depth += 1;
                        valid(depth <= 64)?;
                    }
                    _ => return Err(InvalidValue),
                }
                terms.push(Term {
                    kind,
                    attr,
                    op,
                    names,
                });
            }
            valid(depth == 1)?;
            result.push(Constraint { mask, terms });
        }
        Ok(result)
    }

    fn symbols(&mut self, p: &mut Policy) -> Result<()> {
        let mut common = BTreeMap::new();
        let (_, count) = self.table()?;
        valid(count <= 256)?;
        for _ in 0..count {
            let [len, _, total, n] = self.words()?;
            insert(
                &mut common,
                self.name(len)?,
                self.permissions(Names::new(), total, n)?,
            )?;
        }
        let (max, count) = self.table()?;
        valid(count == max && max <= 512)?;
        for _ in 0..count {
            let [len, clen, id, total, n, nc] = self.words()?;
            valid((1..=max).contains(&id))?;
            insert(&mut p.names.classes, self.name(len)?, id)?;
            let base = if clen == 0 {
                Names::new()
            } else {
                common.get(&self.name(clen)?).ok_or(InvalidValue)?.clone()
            };
            let permissions = self.permissions(base, total, n)?;
            let constraints = self.constraints(nc)?;
            let nv = self.word()?;
            let validate = self.constraints(nv)?;
            let defaults = self.words()?;
            insert(
                &mut p.classes,
                id,
                Class {
                    permissions,
                    constraints,
                    validate,
                    defaults,
                },
            )?;
        }
        let (max, count) = self.table()?;
        valid(max == count)?;
        for _ in 0..count {
            let [len, id, _bounds] = self.words()?;
            valid((1..=max).contains(&id))?;
            insert(&mut p.names.roles, self.name(len)?, id)?;
            insert(
                &mut p.roles,
                id,
                Role {
                    dominates: self.bitmap()?,
                    types: self.bitmap()?,
                },
            )?;
        }
        let (max, count) = self.table()?;
        for _ in 0..count {
            let [len, id, props, bounds] = self.words()?;
            valid((1..=max).contains(&id) && bounds <= max && props & !7 == 0)?;
            insert(&mut p.names.types, self.name(len)?, id)?;
            if props & 1 != 0 {
                insert(&mut p.types, id, (props & 2 != 0, bounds))?;
            }
        }
        valid(p.types.len() == max as usize)?;
        let (max, count) = self.table()?;
        valid(max == count)?;
        for _ in 0..count {
            let [len, id, _bounds] = self.words()?;
            valid((1..=max).contains(&id))?;
            insert(&mut p.names.users, self.name(len)?, id)?;
            insert(
                &mut p.users,
                id,
                User {
                    roles: self.bitmap()?,
                    range: self.range()?,
                },
            )?;
            self.level()?;
        }
        let (_, count) = self.table()?;
        for _ in 0..count {
            let [id, state] = self.words()?;
            valid(state <= 1)?;
            let state = state != 0;
            let boolean = Boolean {
                name: self.string()?,
                state,
                pending: state,
            };
            insert(&mut p.booleans, id, boolean)?;
        }
        let (max, count) = self.table()?;
        for _ in 0..count {
            let [len, alias] = self.words()?;
            let name = self.name(len)?;
            let level = self.level()?;
            let id = level.sensitivity;
            valid((1..=max).contains(&id))?;
            insert(&mut p.names.sensitivities, name, id)?;
            if alias == 0 {
                insert(&mut p.levels, id, level.cats)?;
            }
        }
        let (max, count) = self.table()?;
        for _ in 0..count {
            let [len, id, _alias] = self.words()?;
            valid((1..=max).contains(&id))?;
            insert(&mut p.names.categories, self.name(len)?, id)?;
        }
        Ok(())
    }

    fn rules(&mut self, p: &Policy, out: &mut Vec<Rule>, conditional: bool) -> Result<()> {
        let count = self.word()? as usize;
        valid(count <= self.0.len() / 12 && out.len() + count <= 150_000)?;
        out.try_reserve_exact(count).map_err(|_| InvalidValue)?;
        for _ in 0..count {
            let (source, target, class) = (self.short()?, self.short()?, self.short()?);
            let raw = self.short()?;
            let kind = if conditional { raw & !0x8000 } else { raw };
            valid(
                source > 0
                    && source as usize <= p.types.len()
                    && target > 0
                    && target as usize <= p.types.len()
                    && p.classes.contains_key(&u32::from(class)),
            )?;
            let data = match kind {
                1 | 2 | 4 => self.word()?,
                16 | 32 | 64 => {
                    let ty = self.word()?;
                    valid(matches!(p.types.get(&ty), Some((false, _))))?;
                    ty
                }
                0x100 | 0x200 | 0x400 => {
                    // Extended (driver/function) permissions never grant an ordinary AV bit.
                    self.take(34)?;
                    0
                }
                _ => return Err(InvalidValue),
            };
            out.push(Rule {
                source,
                target,
                class,
                kind,
                data,
            });
        }
        Ok(())
    }

    fn conditional(&mut self, p: &Policy) -> Result<Cond> {
        self.word()?; // recompute the saved state from the boolean symbol table
        let count = self.word()?;
        valid(count <= 64)?;
        let mut expr = Vec::new();
        for _ in 0..count {
            let [op, id] = self.words()?;
            expr.push((op, id));
        }
        let mut cond = Cond {
            expr,
            when_true: Vec::new(),
            when_false: Vec::new(),
        };
        self.rules(p, &mut cond.when_true, true)?;
        self.rules(p, &mut cond.when_false, true)?;
        Ok(cond)
    }

    fn transitions(&mut self, p: &mut Policy, version: u32) -> Result<()> {
        for _ in 0..self.word()? {
            let [role, ty, new, class] = self.words()?;
            insert(&mut p.role_transitions, (role, ty, class), new)?;
        }
        for _ in 0..self.word()? {
            let [a, b] = self.words()?;
            p.role_allow.push((a, b));
        }
        for _ in 0..self.word()? {
            let name = self.string()?;
            if version < 33 {
                let [source, target, class, new] = self.words()?;
                valid(source != 0 && source as usize <= p.types.len())?;
                let bit = source - 1;
                let mut types = Bitmap::default();
                types.0.push((bit & !63, 1 << (bit % 64)));
                p.filenames.push((name, target, class, types, new));
            } else {
                let [target, class, count] = self.words()?;
                valid(count > 0 && count <= p.types.len() as u32)?;
                for _ in 0..count {
                    let types = self.bitmap()?;
                    p.filenames
                        .push((name.clone(), target, class, types, self.word()?));
                }
            }
        }
        Ok(())
    }

    /// An `ocontext` label must name a context the policy itself allows.
    fn object_context(&mut self, p: &Policy) -> Result<Context> {
        let ctx = self.context()?;
        valid(p.valid_context(&ctx))?;
        Ok(ctx)
    }

    fn objects(&mut self, p: &mut Policy, tables: u32) -> Result<()> {
        for table in 0..tables {
            for _ in 0..self.word()? {
                match table {
                    0 => {
                        let sid = self.word()?;
                        let ctx = self.object_context(p)?;
                        valid((1..FIRST_DYNAMIC).contains(&sid))?;
                        insert(&mut p.sids, sid, ctx)?;
                        continue;
                    }
                    1 | 3 => {
                        self.string()?;
                        self.context()?;
                    }
                    2 => {
                        self.take(12)?;
                    }
                    4 => {
                        self.take(8)?;
                    }
                    5 => {
                        let behavior = self.word()?;
                        let fstype = self.string()?;
                        let ctx = self.object_context(p)?;
                        p.fs_use.push((fstype, behavior, ctx));
                        continue;
                    }
                    6 => {
                        self.take(32)?;
                    }
                    7 => {
                        self.take(16)?;
                    }
                    8 => {
                        let [len, _] = self.words()?;
                        self.name(len)?;
                    }
                    _ => return Err(InvalidValue),
                }
                self.context()?;
            }
        }
        for _ in 0..self.word()? {
            let fstype = self.string()?;
            for _ in 0..self.word()? {
                let path = self.string()?;
                let class = self.word()?;
                let context = self.object_context(p)?;
                valid(p.genfs.len() < 65536)?;
                p.genfs.push(Genfs {
                    fstype: fstype.clone(),
                    path,
                    class,
                    context,
                });
            }
        }
        for _ in 0..self.word()? {
            let [s, t, c] = self.words()?;
            insert(&mut p.ranges, (s, t, c), self.range()?)?;
        }
        for i in 0..p.types.len() {
            let mut attrs = self.bitmap()?;
            valid(
                attrs
                    .bits()
                    .all(|b| b == i as u32 || matches!(p.types.get(&(b + 1)), Some((true, _)))),
            )?;
            if !attrs.has(i as u32) {
                attrs.set(i as u32);
            }
            p.attrs.push(attrs);
        }
        valid(self.0.is_empty() && p.sids.contains_key(&1))
    }
}

impl Policy {
    pub(in crate::selinux) fn parse(blob: &[u8], info: PolicydbSummary) -> Result<Self> {
        if !(30..=33).contains(&info.version) {
            return Err(SelinuxError::UnsupportedVersion);
        }
        valid(info.sym_num == 8 && info.ocon_num == if info.version >= 31 { 9 } else { 7 })?;
        let mut r = Reader(
            blob.get(POLICYDB_EXT_HEADER_LEN..)
                .ok_or(SelinuxError::TruncatedPolicy)?,
        );
        let capabilities = r.bitmap()?;
        let mut policy = Self {
            capabilities,
            mls: info.mls,
            permissive: r.bitmap()?,
            ..Self::default()
        };
        r.symbols(&mut policy)?;
        let mut rules = Vec::new();
        r.rules(&policy, &mut rules, false)?;
        let mut total = rules.len();
        for _ in 0..r.word()? {
            let cond = r.conditional(&policy)?;
            total += cond.when_true.len() + cond.when_false.len();
            valid(total <= 150_000)?;
            policy.conds.push(cond);
        }
        policy.avtab = rules;
        policy.apply_conditions()?;
        r.transitions(&mut policy, info.version)?;
        r.objects(&mut policy, info.ocon_num)?;
        Ok(policy)
    }
}
