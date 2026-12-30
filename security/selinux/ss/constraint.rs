//! The binary constraint language uses postfix expressions. Depth and
//! operand types are checked during load, before any access decision.
use super::*;

fn compare(op: u32, eq: bool, dom: bool, domby: bool) -> bool {
    match op {
        1 => eq,
        2 => !eq,
        3 => dom,
        4 => domby,
        5 => !dom && !domby,
        _ => false,
    }
}

impl Policy {
    pub(super) fn satisfies(
        &self,
        rule: &Constraint,
        s: &Context,
        t: &Context,
        third: Option<&Context>,
    ) -> bool {
        let mut stack = [false; 64];
        let mut n = 0;
        for term in &rule.terms {
            let Term {
                kind,
                attr,
                op,
                names,
            } = term;
            match kind {
                1 => stack[n - 1] = !stack[n - 1],
                2 | 3 => {
                    n -= 1;
                    stack[n - 1] = if *kind == 2 {
                        stack[n - 1] && stack[n]
                    } else {
                        stack[n - 1] || stack[n]
                    };
                }
                4 => {
                    stack[n] = match attr {
                        1 | 4 => {
                            let eq = if *attr == 1 {
                                s.user == t.user
                            } else {
                                s.ty == t.ty
                            };
                            (*op == 1 && eq) || (*op == 2 && !eq)
                        }
                        2 => compare(
                            *op,
                            s.role == t.role,
                            self.roles[&s.role].dominates.has(t.role - 1),
                            self.roles[&t.role].dominates.has(s.role - 1),
                        ),
                        _ => {
                            let (a, b) = match attr {
                                32 => (&s.range.low, &t.range.low),
                                64 => (&s.range.low, &t.range.high),
                                128 => (&s.range.high, &t.range.low),
                                256 => (&s.range.high, &t.range.high),
                                512 => (&s.range.low, &s.range.high),
                                1024 => (&t.range.low, &t.range.high),
                                _ => return false,
                            };
                            compare(*op, a == b, a.dominates(b), b.dominates(a))
                        }
                    };
                    n += 1;
                }
                5 => {
                    let c = match attr & 24 {
                        0 => s,
                        8 => t,
                        16 => match third {
                            Some(c) => c,
                            None => return false,
                        },
                        _ => return false,
                    };
                    let id = match attr & 7 {
                        1 => c.user,
                        2 => c.role,
                        4 => c.ty,
                        _ => return false,
                    };
                    stack[n] = names.has(id - 1) == (*op == 1);
                    n += 1;
                }
                _ => return false,
            }
        }
        stack[0]
    }
}
