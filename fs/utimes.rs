use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Timespec;

const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = (1 << 30) - 2;

pub fn parse_time(t: Timespec, now: (u64, u64)) -> Result<Option<(u64, u64)>, Errno> {
    if t.tv_nsec == UTIME_OMIT {
        Ok(None)
    } else if t.tv_nsec == UTIME_NOW {
        Ok(Some(now))
    } else if t.tv_sec < 0 || t.tv_nsec < 0 || t.tv_nsec >= 1_000_000_000 {
        Err(Errno::EINVAL)
    } else {
        Ok(Some((t.tv_sec as u64, t.tv_nsec as u64)))
    }
}
