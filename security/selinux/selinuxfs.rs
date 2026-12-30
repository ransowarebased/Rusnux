//! SELinux pseudo-file controls and transactions.
use super::*;
use alloc::{format, vec::Vec};
/// Write a decimal representation of `value` into `out`, returning byte count.
fn format_u32_decimal(mut value: u32, out: &mut [u8]) -> Result<usize, SelinuxError> {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if value == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while value > 0 {
            tmp[n] = b'0' + (value % 10) as u8;
            value /= 10;
            n += 1;
        }
    }
    if out.len() < n {
        return Err(SelinuxError::BufferTooSmall);
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    Ok(n)
}

#[inline]
fn copy_bytes(src: &[u8], out: &mut [u8]) -> Result<usize, SelinuxError> {
    if out.len() < src.len() {
        return Err(SelinuxError::BufferTooSmall);
    }
    out[..src.len()].copy_from_slice(src);
    Ok(src.len())
}

/// Parse a boolean flag written to `enforce` or `checkreqprot` (`0`/`1`, `"0"`, `"1"`, optional whitespace/NUL).
fn parse_bool_input(data: &[u8]) -> Result<u8, SelinuxError> {
    if data.is_empty() {
        return Err(SelinuxError::InvalidValue);
    }
    // Strip trailing ASCII whitespace and NUL bytes.
    let mut end = data.len();
    while end > 0 {
        let b = data[end - 1];
        if b == 0 || b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' {
            end -= 1;
        } else {
            break;
        }
    }
    let trimmed = &data[..end];
    match trimmed {
        [0] | b"0" => Ok(0),
        [1] | b"1" => Ok(1),
        _ => Err(SelinuxError::InvalidValue),
    }
}

impl SelinuxState {
    /// Read a non-transactional control file.
    pub fn read_node(&self, name: &str, out: &mut [u8]) -> Result<usize, SelinuxError> {
        match name {
            "enforce" => format_u32_decimal(self.mode().as_u32(), out),
            "checkreqprot" => format_u32_decimal(self.checkreqprot(), out),
            "mls" => format_u32_decimal(self.mls(), out),
            "policyvers" => format_u32_decimal(self.policyvers(), out),
            "deny_unknown" => format_u32_decimal(self.deny_unknown(), out),
            "status" => copy_bytes(&self.status().to_le_bytes(), out),
            "load" | "validatetrans" => Err(SelinuxError::WriteOnlyNode),
            "access" | "context" | "create" => Ok(0),
            _ => Err(SelinuxError::UnknownNode),
        }
    }

    /// Write a control. The kernel checks the caller before copying the payload.
    pub fn write_node(&mut self, name: &str, data: &[u8]) -> Result<usize, SelinuxError> {
        match name {
            "enforce" => self.enforce_write(parse_bool_input(data)?)?,
            "checkreqprot" => self.checkreqprot = u32::from(parse_bool_input(data)?),
            "load" => {
                self.load_policy(data)?;
            }
            "mls" | "policyvers" | "deny_unknown" | "status" => {
                return Err(SelinuxError::ReadOnlyNode)
            }
            _ => return Err(SelinuxError::UnknownNode),
        }
        Ok(data.len())
    }

    /// The caller stores the response on the open file, never globally.
    pub fn transaction(&mut self, name: &str, data: &[u8]) -> Result<Vec<u8>, SelinuxError> {
        use SelinuxError::InvalidValue;
        if name == "context" {
            let sid = self.context_to_sid(data)?;
            return self.sid_to_context(sid);
        }
        let text = core::str::from_utf8(data.strip_suffix(&[0]).unwrap_or(data))
            .map_err(|_| InvalidValue)?;
        let mut fields = text.split_ascii_whitespace();
        let s = self.context_to_sid(fields.next().ok_or(InvalidValue)?.as_bytes())?;
        let t = self.context_to_sid(fields.next().ok_or(InvalidValue)?.as_bytes())?;
        let class = fields
            .next()
            .ok_or(InvalidValue)?
            .parse::<u16>()
            .map_err(|_| InvalidValue)?;
        match name {
            "access" => {
                if let Some(mask) = fields.next() {
                    u32::from_str_radix(mask, 16).map_err(|_| InvalidValue)?;
                }
                if fields.next().is_some() {
                    return Err(InvalidValue);
                }
                let av = self.compute_av(s, t, class)?;
                Ok(format!(
                    "{:x} ffffffff {:x} {:x} {} {}",
                    av.allowed,
                    av.auditallow,
                    av.auditdeny,
                    self.policyload(),
                    u32::from(av.permissive)
                )
                .into_bytes())
            }
            "create" => {
                let sid = self.transition_sid(s, t, class, fields.next())?;
                self.sid_to_context(sid)
            }
            "validatetrans" => {
                let actor = self.context_to_sid(fields.next().ok_or(InvalidValue)?.as_bytes())?;
                self.validate_transition(s, t, actor, class)?;
                Ok(Vec::new())
            }
            _ => Err(SelinuxError::UnknownNode),
        }
    }
}
