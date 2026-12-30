//! Per-task security state, as `struct task_security_struct` in Linux.

/// SIDs carried by one task. Zero means "not set" for the optional fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskSecurity {
    /// Current domain.
    pub sid: u32,
    /// Domain before the last `execve`.
    pub osid: u32,
    /// Domain requested for the next `execve` (`/proc/self/attr/exec`).
    pub exec_sid: u32,
    /// Label requested for new files (`/proc/self/attr/fscreate`).
    pub create_sid: u32,
    /// Label requested for new sockets (`/proc/self/attr/sockcreate`).
    pub sockcreate_sid: u32,
}

impl TaskSecurity {
    /// A task in `sid` with no pending requests.
    pub const fn new(sid: u32) -> Self {
        Self {
            sid,
            osid: sid,
            exec_sid: 0,
            create_sid: 0,
            sockcreate_sid: 0,
        }
    }

    /// Commit the domain chosen by `execve`. Pending requests are consumed.
    pub fn exec(&mut self, next: u32) {
        *self = Self {
            osid: self.sid,
            ..Self::new(next)
        };
    }
}
