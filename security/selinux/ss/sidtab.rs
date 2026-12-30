//! Dynamic SIDs survive a reload by re-resolving the original context.
use super::*;

impl Policy {
    pub(super) fn intern(&mut self, c: Context) -> Result<u32> {
        if let Some((&sid, _)) = self.sids.iter().find(|(_, v)| **v == c) {
            return Ok(sid);
        }
        let sid = self
            .sids
            .last_key_value()
            .map_or(FIRST_DYNAMIC, |(&n, _)| (n + 1).max(FIRST_DYNAMIC));
        valid(sid < FIRST_DYNAMIC + 4096)?;
        self.sids.insert(sid, c);
        Ok(sid)
    }

    pub(in crate::selinux) fn context_sid(&mut self, label: &[u8]) -> Result<u32> {
        self.intern(self.parse_context(label)?)
    }

    pub(in crate::selinux) fn migrate(&mut self, old: &Self) -> Result<()> {
        for (&sid, _) in old.sids.range(FIRST_DYNAMIC..) {
            let ctx = self.parse_context(&old.label(sid)?)?;
            self.sids.insert(sid, ctx);
        }
        Ok(())
    }
}
