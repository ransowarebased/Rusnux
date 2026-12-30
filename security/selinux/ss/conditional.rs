//! Booleans and the conditional rules they switch. Rules of both branches are
//! kept so that `commit_pending_bools` can rebuild the active AV table.
use super::*;

/// Marks a rule in the active table as coming from a conditional block.
pub(super) const RULE_CONDITIONAL: u16 = 0x8000;

pub(super) struct Boolean {
    pub(super) name: String,
    pub(super) state: bool,
    pub(super) pending: bool,
}

/// Postfix expression over boolean IDs and the rules of its two branches.
pub(super) struct Cond {
    pub(super) expr: Vec<(u32, u32)>,
    pub(super) when_true: Vec<Rule>,
    pub(super) when_false: Vec<Rule>,
}

pub(super) fn evaluate(expr: &[(u32, u32)], bools: &BTreeMap<u32, Boolean>) -> Result<bool> {
    let mut stack = [false; 64];
    let mut depth = 0;
    for &(op, id) in expr {
        match op {
            1 if depth < stack.len() => {
                stack[depth] = bools.get(&id).ok_or(InvalidValue)?.state;
                depth += 1;
            }
            2 if depth > 0 => stack[depth - 1] = !stack[depth - 1],
            3..=7 if depth >= 2 => {
                depth -= 1;
                let (a, b) = (stack[depth - 1], stack[depth]);
                stack[depth - 1] = match op {
                    3 => a || b,
                    4 => a && b,
                    5 | 7 => a != b,
                    _ => a == b,
                };
            }
            _ => return Err(InvalidValue),
        }
    }
    valid(depth == 1)?;
    Ok(stack[0])
}

impl Policy {
    /// Replace the conditional part of the AV table with the selected branches.
    pub(super) fn apply_conditions(&mut self) -> Result<()> {
        self.avtab.retain(|r| r.kind & RULE_CONDITIONAL == 0);
        for cond in &self.conds {
            let rules = if evaluate(&cond.expr, &self.booleans)? {
                &cond.when_true
            } else {
                &cond.when_false
            };
            self.avtab
                .try_reserve(rules.len())
                .map_err(|_| InvalidValue)?;
            self.avtab.extend(rules.iter().map(|&r| Rule {
                kind: r.kind | RULE_CONDITIONAL,
                ..r
            }));
        }
        self.avtab.sort_unstable_by_key(Rule::key);
        Ok(())
    }

    pub(in crate::selinux) fn boolean_names(&self) -> impl Iterator<Item = &str> {
        self.booleans.values().map(|b| b.name.as_str())
    }

    /// Current and pending values.
    pub(in crate::selinux) fn boolean(&self, name: &str) -> Option<(bool, bool)> {
        self.booleans
            .values()
            .find(|b| b.name == name)
            .map(|b| (b.state, b.pending))
    }

    pub(in crate::selinux) fn set_pending_boolean(&mut self, name: &str, value: bool) -> Result<()> {
        self.booleans
            .values_mut()
            .find(|b| b.name == name)
            .ok_or(InvalidValue)?
            .pending = value;
        Ok(())
    }

    pub(in crate::selinux) fn commit_booleans(&mut self) -> Result<()> {
        for b in self.booleans.values_mut() {
            b.state = b.pending;
        }
        self.apply_conditions()
    }

    /// Carry boolean values over a reload, matched by name.
    pub(in crate::selinux) fn preserve_booleans(&mut self, old: &Self) -> Result<()> {
        for b in self.booleans.values_mut() {
            if let Some((state, _)) = old.boolean(&b.name) {
                b.state = state;
                b.pending = state;
            }
        }
        self.apply_conditions()
    }
}
