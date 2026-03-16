use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_SECURITY_DOMAINS: usize = 2048;
pub const MAX_SANDBOX_POLICIES: usize = 2048;
pub const MAX_LSM_HOOK_EVENTS: usize = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Capability {
    ProcessSpawn = 1,
    VmMap = 2,
    DeviceIo = 3,
    NetAdmin = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SecurityLabel {
    System,
    Service,
    User,
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResourceClass {
    File,
    Process,
    Network,
    Device,
    Ipc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Access {
    Read,
    Write,
    Execute,
    Admin,
}

#[derive(Debug, Clone, Copy)]
pub struct SecurityDomain {
    pub id: u32,
    pub label: SecurityLabel,
    pub sandboxed: bool,
    pub seccomp_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct LsmDecision {
    pub allowed: bool,
    pub reason_code: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct SandboxPolicy {
    pub domain_id: u32,
    pub max_threads: u16,
    pub max_mem_mb: u32,
    pub net_isolated: bool,
    pub fs_readonly: bool,
}

static POLICY_INITIALIZED: AtomicBool = AtomicBool::new(false);
static NEXT_DOMAIN: AtomicU32 = AtomicU32::new(1);
static DOMAIN_COUNT: AtomicUsize = AtomicUsize::new(0);
static SANDBOX_COUNT: AtomicUsize = AtomicUsize::new(0);
static LSM_ALLOWED: AtomicU64 = AtomicU64::new(0);
static LSM_DENIED: AtomicU64 = AtomicU64::new(0);
static LSM_HOOK_EVENTS: AtomicU64 = AtomicU64::new(0);

pub fn init_policy() -> KernelResult<()> {
    if POLICY_INITIALIZED.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }
    NEXT_DOMAIN.store(1, Ordering::Release);
    DOMAIN_COUNT.store(0, Ordering::Release);
    SANDBOX_COUNT.store(0, Ordering::Release);
    LSM_ALLOWED.store(0, Ordering::Release);
    LSM_DENIED.store(0, Ordering::Release);
    LSM_HOOK_EVENTS.store(0, Ordering::Release);
    Ok(())
}

pub const fn validate_capability(cap: u8) -> KernelResult<Capability> {
    match cap {
        1 => Ok(Capability::ProcessSpawn),
        2 => Ok(Capability::VmMap),
        3 => Ok(Capability::DeviceIo),
        4 => Ok(Capability::NetAdmin),
        _ => Err(KernelError::InvalidCapability),
    }
}

pub fn register_security_domain(label: SecurityLabel, sandboxed: bool, seccomp_hash: u64) -> KernelResult<SecurityDomain> {
    if !POLICY_INITIALIZED.load(Ordering::Acquire)
        || DOMAIN_COUNT.load(Ordering::Acquire) >= MAX_SECURITY_DOMAINS
        || (sandboxed && seccomp_hash == 0)
    {
        return Err(KernelError::InvalidState);
    }

    let id = NEXT_DOMAIN.fetch_add(1, Ordering::AcqRel);
    DOMAIN_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(SecurityDomain {
        id,
        label,
        sandboxed,
        seccomp_hash,
    })
}

pub fn install_sandbox_policy(policy: SandboxPolicy) -> KernelResult<()> {
    if !POLICY_INITIALIZED.load(Ordering::Acquire)
        || policy.domain_id == 0
        || policy.max_threads == 0
        || policy.max_mem_mb < 16
        || SANDBOX_COUNT.load(Ordering::Acquire) >= MAX_SANDBOX_POLICIES
    {
        return Err(KernelError::InvalidState);
    }

    SANDBOX_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn lsm_authorize(subject: SecurityDomain, object: SecurityLabel, class: ResourceClass, access: Access) -> KernelResult<LsmDecision> {
    if !POLICY_INITIALIZED.load(Ordering::Acquire) || subject.id == 0 {
        return Err(KernelError::InvalidState);
    }

    if LSM_HOOK_EVENTS.load(Ordering::Acquire) >= MAX_LSM_HOOK_EVENTS as u64 {
        return Err(KernelError::OutOfMemory);
    }

    let allowed = match (subject.label, object, class, access) {
        (SecurityLabel::System, _, _, _) => true,
        (SecurityLabel::Service, SecurityLabel::System, _, Access::Admin) => false,
        (SecurityLabel::Untrusted, _, ResourceClass::Device, _) => false,
        (SecurityLabel::Untrusted, SecurityLabel::System, _, _) => false,
        (_, _, ResourceClass::Network, Access::Admin) if subject.sandboxed => false,
        _ => true,
    };

    LSM_HOOK_EVENTS.fetch_add(1, Ordering::AcqRel);
    if allowed {
        LSM_ALLOWED.fetch_add(1, Ordering::AcqRel);
    } else {
        LSM_DENIED.fetch_add(1, Ordering::AcqRel);
    }

    Ok(LsmDecision {
        allowed,
        reason_code: if allowed { 0 } else { 0x10 },
    })
}

pub fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }

    let mut diff = 0u8;
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn security_stats() -> (usize, usize, u64, u64, u64) {
    (
        DOMAIN_COUNT.load(Ordering::Acquire),
        SANDBOX_COUNT.load(Ordering::Acquire),
        LSM_ALLOWED.load(Ordering::Acquire),
        LSM_DENIED.load(Ordering::Acquire),
        LSM_HOOK_EVENTS.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    POLICY_INITIALIZED.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static SECURITY_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn ct_eq_works() {
        let _guard = SECURITY_TEST_LOCK.lock().expect("lock");
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secRet"));
    }

    #[test]
    fn mac_lsm_and_sandbox_policy_flow() {
        let _guard = SECURITY_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_policy().expect("init");

        let untrusted = register_security_domain(SecurityLabel::Untrusted, true, 0xABCD).expect("domain");
        install_sandbox_policy(SandboxPolicy {
            domain_id: untrusted.id,
            max_threads: 8,
            max_mem_mb: 256,
            net_isolated: true,
            fs_readonly: true,
        })
        .expect("sandbox");

        let denied = lsm_authorize(
            untrusted,
            SecurityLabel::System,
            ResourceClass::Device,
            Access::Write,
        )
        .expect("lsm1");
        assert!(!denied.allowed);

        let allowed = lsm_authorize(
            untrusted,
            SecurityLabel::User,
            ResourceClass::Ipc,
            Access::Read,
        )
        .expect("lsm2");
        assert!(allowed.allowed);

        let st = security_stats();
        assert_eq!(st.0, 1);
        assert_eq!(st.1, 1);
        assert!(st.3 >= 1);
    }
}
