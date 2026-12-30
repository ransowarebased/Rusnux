use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;
use rusnux_security::selinux::SelinuxError;

pub(super) fn selinux_to_errno(err: SelinuxError) -> Errno {
    match err {
        SelinuxError::UnknownNode => Errno::ENOENT,
        SelinuxError::ReadOnlyNode | SelinuxError::WriteOnlyNode | SelinuxError::AccessDenied => {
            Errno::EACCES
        }
        SelinuxError::BufferTooSmall => Errno::ENOSPC,
        SelinuxError::EmptyPolicy
        | SelinuxError::TruncatedPolicy
        | SelinuxError::BadMagic
        | SelinuxError::BadPolicyString
        | SelinuxError::UnsupportedVersion
        | SelinuxError::InvalidValue => Errno::EINVAL,
    }
}

pub(super) fn is_known_selinux_node(name: &str) -> bool {
    matches!(
        name,
        "enforce"
            | "checkreqprot"
            | "mls"
            | "policyvers"
            | "deny_unknown"
            | "status"
            | "load"
            | "access"
            | "context"
            | "create"
            | "validatetrans"
    )
}

impl KernelSyscallRuntime {
    pub(super) fn selinux_node_size(&self, name: &str) -> Option<usize> {
        let mut tmp = [0u8; 128];
        match self.selinux.read_node(name, &mut tmp) {
            Ok(n) => Some(n),
            Err(SelinuxError::WriteOnlyNode) => Some(0),
            Err(_) => None,
        }
    }
}

impl KernelSyscallRuntime {
    pub(crate) fn write_selinux_node(&mut self,fd:i32,name:&str,buf:usize,count:usize)->Result<usize,Errno>{
        use crate::{file::FdKind,uaccess};
        use rusnux_security::selinux::{SECINITSID_SECURITY,MAX_POLICY_BYTES,SELINUX_MAX_CONTEXT_LEN};
        let perm=match name {
            "load"=>"load_policy","enforce"=>"setenforce","checkreqprot"=>"setcheckreqprot",
            "access"=>"compute_av","context"=>"check_context","create"=>"compute_create",
            "validatetrans"=>"validate_trans",_=>return Err(Errno::EACCES)
        };
        let control=matches!(name,"load"|"enforce"|"checkreqprot");
        if control && self.euid!=0 {return Err(Errno::EPERM)}
        if self.selinux.policy_info().is_some(){
            self.mac_allow(SECINITSID_SECURITY,"security",&[perm])?;
        }
        let limit=if name=="load" {MAX_POLICY_BYTES} else {3*SELINUX_MAX_CONTEXT_LEN+64};
        if count>limit {return Err(Errno::EFBIG)}
        if count==0 {return Err(Errno::EINVAL)}
        uaccess::validate_user_range(buf,count,false)?;
        let mut input=alloc::vec::Vec::new();
        input.try_reserve_exact(count).map_err(|_|Errno::ENOMEM)?;
        input.resize(count,0);
        uaccess::copy_from_user(buf,&mut input)?;
        if control {return self.selinux.write_node(name,&input).map_err(selinux_to_errno)}
        let result=self.selinux.transaction(name,&input).map_err(selinux_to_errno)?;
        let entry=self.fds[fd as usize].as_mut().ok_or(Errno::EBADF)?;
        if let FdKind::SelinuxNode{reply,offset,..}=&mut entry.kind {
            *reply=result;
            *offset=0;
        }
        Ok(count)
    }
}
