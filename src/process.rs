use crate::{memory, KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub type Pid = u32;

pub const MAX_SERVICES: usize = 2048;
pub const MAX_PACKAGES: usize = 4096;
pub const MAX_USERS: usize = 4096;
pub const MAX_SESSIONS: usize = 4096;
pub const MAX_LOG_EVENTS: usize = 65535;
pub const MAX_TRACES: usize = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceState {
    Stopped,
    Starting,
    Running,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UserRole {
    Admin,
    Standard,
    Guest,
    EnterpriseManaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UpdateChannel {
    Stable,
    Beta,
    EnterpriseLts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecoveryMode {
    Normal,
    SafeMode,
    Recovery,
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ComplianceRegion {
    Global,
    Eu,
    Us,
    Apac,
}

#[derive(Debug, Clone, Copy)]
pub struct UserAccount {
    pub uid: u32,
    pub role: UserRole,
    pub enterprise_bound: bool,
    pub mfa_required: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Session {
    pub sid: u32,
    pub uid: u32,
    pub tty_hash: u64,
    pub active: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ServiceUnit {
    pub id: u32,
    pub name_hash: u64,
    pub pid: Pid,
    pub state: ServiceState,
    pub restart_budget: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct PackageRecord {
    pub id: u32,
    pub name_hash: u64,
    pub version: u32,
    pub signed: bool,
    pub rollback_version: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct UpdatePlan {
    pub package_id: u32,
    pub from_version: u32,
    pub to_version: u32,
    pub channel: UpdateChannel,
    pub atomic: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct CrashDump {
    pub pid: Pid,
    pub reason_hash: u64,
    pub trace_id: u64,
    pub bytes: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct PerfGovernor {
    pub numa_aware: bool,
    pub io_tuned: bool,
    pub power_saver: bool,
    pub max_freq_percent: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct ComplianceProfile {
    pub region: ComplianceRegion,
    pub crypto_export_allowed: bool,
    pub privacy_mode: bool,
    pub enterprise_compliance_hash: u64,
}

static PROCESS_READY: AtomicBool = AtomicBool::new(false);
static SCHED_QUANTUM: AtomicU32 = AtomicU32::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);
static NEXT_PID: AtomicU32 = AtomicU32::new(1);
static NEXT_UID: AtomicU32 = AtomicU32::new(1);
static NEXT_SID: AtomicU32 = AtomicU32::new(1);
static NEXT_SERVICE: AtomicU32 = AtomicU32::new(1);
static NEXT_PACKAGE: AtomicU32 = AtomicU32::new(1);

static SERVICE_COUNT: AtomicUsize = AtomicUsize::new(0);
static PACKAGE_COUNT: AtomicUsize = AtomicUsize::new(0);
static USER_COUNT: AtomicUsize = AtomicUsize::new(0);
static SESSION_COUNT: AtomicUsize = AtomicUsize::new(0);
static LOG_COUNT: AtomicUsize = AtomicUsize::new(0);
static TRACE_COUNT: AtomicUsize = AtomicUsize::new(0);
static CRASH_DUMP_COUNT: AtomicUsize = AtomicUsize::new(0);
static UPDATE_COUNT: AtomicUsize = AtomicUsize::new(0);
static ROLLBACK_COUNT: AtomicUsize = AtomicUsize::new(0);
static INSTALL_COUNT: AtomicUsize = AtomicUsize::new(0);
static IAM_DENIALS: AtomicUsize = AtomicUsize::new(0);
static PERF_TUNING_EVENTS: AtomicUsize = AtomicUsize::new(0);
static COMPLIANCE_APPLIED: AtomicUsize = AtomicUsize::new(0);
static REBOOT_MODE: AtomicU16 = AtomicU16::new(RecoveryMode::Normal as u16);

pub fn init_scheduler(quantum_ticks: u32) -> KernelResult<()> {
    if quantum_ticks == 0 {
        return Err(KernelError::InvalidState);
    }

    PROCESS_READY.store(true, Ordering::Release);
    SCHED_QUANTUM.store(quantum_ticks, Ordering::Release);
    TICKS.store(0, Ordering::Release);
    NEXT_PID.store(1, Ordering::Release);
    NEXT_UID.store(1, Ordering::Release);
    NEXT_SID.store(1, Ordering::Release);
    NEXT_SERVICE.store(1, Ordering::Release);
    NEXT_PACKAGE.store(1, Ordering::Release);
    SERVICE_COUNT.store(0, Ordering::Release);
    PACKAGE_COUNT.store(0, Ordering::Release);
    USER_COUNT.store(0, Ordering::Release);
    SESSION_COUNT.store(0, Ordering::Release);
    LOG_COUNT.store(0, Ordering::Release);
    TRACE_COUNT.store(0, Ordering::Release);
    CRASH_DUMP_COUNT.store(0, Ordering::Release);
    UPDATE_COUNT.store(0, Ordering::Release);
    ROLLBACK_COUNT.store(0, Ordering::Release);
    INSTALL_COUNT.store(0, Ordering::Release);
    IAM_DENIALS.store(0, Ordering::Release);
    PERF_TUNING_EVENTS.store(0, Ordering::Release);
    COMPLIANCE_APPLIED.store(0, Ordering::Release);
    REBOOT_MODE.store(RecoveryMode::Normal as u16, Ordering::Release);
    Ok(())
}

pub fn tick() {
    TICKS.fetch_add(1, Ordering::AcqRel);
}

pub fn should_preempt() -> bool {
    let q = SCHED_QUANTUM.load(Ordering::Acquire);
    let t = TICKS.load(Ordering::Acquire);
    q != 0 && t.is_multiple_of(q as u64)
}

pub fn spawn_minimal_task(stack_pages: usize) -> KernelResult<Pid> {
    let _stack_start = memory::alloc_pages(stack_pages)?;
    Ok(NEXT_PID.fetch_add(1, Ordering::AcqRel))
}

pub fn boot_userland_init(init_hash: u64, services_hash: u64, shell_hash: u64) -> KernelResult<()> {
    if !PROCESS_READY.load(Ordering::Acquire) || init_hash == 0 || services_hash == 0 || shell_hash == 0 {
        return Err(KernelError::InvalidState);
    }
    LOG_COUNT.fetch_add(1, Ordering::AcqRel);
    TRACE_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn install_package(name_hash: u64, version: u32, signed: bool, rollback_version: Option<u32>) -> KernelResult<PackageRecord> {
    if !PROCESS_READY.load(Ordering::Acquire)
        || name_hash == 0
        || version == 0
        || !signed
        || PACKAGE_COUNT.load(Ordering::Acquire) >= MAX_PACKAGES
    {
        return Err(KernelError::InvalidState);
    }

    if let Some(v) = rollback_version {
        if v >= version {
            return Err(KernelError::InvalidState);
        }
    }

    let id = NEXT_PACKAGE.fetch_add(1, Ordering::AcqRel);
    PACKAGE_COUNT.fetch_add(1, Ordering::AcqRel);
    INSTALL_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(PackageRecord {
        id,
        name_hash,
        version,
        signed,
        rollback_version,
    })
}

pub fn plan_atomic_update(pkg: PackageRecord, to_version: u32, channel: UpdateChannel) -> KernelResult<UpdatePlan> {
    if !PROCESS_READY.load(Ordering::Acquire) || to_version <= pkg.version || !pkg.signed {
        return Err(KernelError::InvalidState);
    }

    Ok(UpdatePlan {
        package_id: pkg.id,
        from_version: pkg.version,
        to_version,
        channel,
        atomic: true,
    })
}

pub fn apply_atomic_update(plan: UpdatePlan) -> KernelResult<()> {
    if !PROCESS_READY.load(Ordering::Acquire) || !plan.atomic || plan.to_version <= plan.from_version {
        return Err(KernelError::InvalidState);
    }
    UPDATE_COUNT.fetch_add(1, Ordering::AcqRel);
    LOG_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn rollback_update(pkg: PackageRecord) -> KernelResult<u32> {
    if !PROCESS_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }
    let target = pkg.rollback_version.ok_or(KernelError::InvalidState)?;
    ROLLBACK_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(target)
}

pub fn set_recovery_mode(mode: RecoveryMode) -> KernelResult<()> {
    if !PROCESS_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }
    REBOOT_MODE.store(mode as u16, Ordering::Release);
    Ok(())
}

pub fn current_recovery_mode() -> RecoveryMode {
    match REBOOT_MODE.load(Ordering::Acquire) as u8 {
        1 => RecoveryMode::SafeMode,
        2 => RecoveryMode::Recovery,
        3 => RecoveryMode::Rollback,
        _ => RecoveryMode::Normal,
    }
}

pub fn create_user_account(role: UserRole, enterprise_bound: bool, mfa_required: bool) -> KernelResult<UserAccount> {
    if !PROCESS_READY.load(Ordering::Acquire) || USER_COUNT.load(Ordering::Acquire) >= MAX_USERS {
        return Err(KernelError::InvalidState);
    }

    let uid = NEXT_UID.fetch_add(1, Ordering::AcqRel);
    USER_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(UserAccount {
        uid,
        role,
        enterprise_bound,
        mfa_required,
    })
}

pub fn open_session(user: UserAccount, tty_hash: u64, mfa_passed: bool) -> KernelResult<Session> {
    if !PROCESS_READY.load(Ordering::Acquire)
        || tty_hash == 0
        || SESSION_COUNT.load(Ordering::Acquire) >= MAX_SESSIONS
        || (user.mfa_required && !mfa_passed)
    {
        IAM_DENIALS.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    let sid = NEXT_SID.fetch_add(1, Ordering::AcqRel);
    SESSION_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Session {
        sid,
        uid: user.uid,
        tty_hash,
        active: true,
    })
}

pub fn start_service(name_hash: u64, restart_budget: u8) -> KernelResult<ServiceUnit> {
    if !PROCESS_READY.load(Ordering::Acquire)
        || name_hash == 0
        || restart_budget == 0
        || SERVICE_COUNT.load(Ordering::Acquire) >= MAX_SERVICES
    {
        return Err(KernelError::InvalidState);
    }

    let pid = spawn_minimal_task(4)?;
    let id = NEXT_SERVICE.fetch_add(1, Ordering::AcqRel);
    SERVICE_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(ServiceUnit {
        id,
        name_hash,
        pid,
        state: ServiceState::Running,
        restart_budget,
    })
}

pub fn log_event(event_code: u16, data: u64) -> KernelResult<()> {
    if !PROCESS_READY.load(Ordering::Acquire) || event_code == 0 || LOG_COUNT.load(Ordering::Acquire) >= MAX_LOG_EVENTS {
        return Err(KernelError::InvalidState);
    }
    let _ = data;
    LOG_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn trace_event(span_id: u64, duration_ns: u64) -> KernelResult<()> {
    if !PROCESS_READY.load(Ordering::Acquire)
        || span_id == 0
        || duration_ns == 0
        || TRACE_COUNT.load(Ordering::Acquire) >= MAX_TRACES
    {
        return Err(KernelError::InvalidState);
    }
    TRACE_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn capture_crash_dump(pid: Pid, reason_hash: u64, trace_id: u64, bytes: u32) -> KernelResult<CrashDump> {
    if !PROCESS_READY.load(Ordering::Acquire) || pid == 0 || reason_hash == 0 || trace_id == 0 || bytes == 0 {
        return Err(KernelError::InvalidState);
    }

    CRASH_DUMP_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(CrashDump {
        pid,
        reason_hash,
        trace_id,
        bytes,
    })
}

pub fn apply_perf_governor(gov: PerfGovernor) -> KernelResult<()> {
    if !PROCESS_READY.load(Ordering::Acquire) || gov.max_freq_percent == 0 || gov.max_freq_percent > 100 {
        return Err(KernelError::InvalidState);
    }
    if gov.numa_aware {
        PERF_TUNING_EVENTS.fetch_add(1, Ordering::AcqRel);
    }
    if gov.io_tuned {
        PERF_TUNING_EVENTS.fetch_add(1, Ordering::AcqRel);
    }
    if gov.power_saver {
        PERF_TUNING_EVENTS.fetch_add(1, Ordering::AcqRel);
    }
    Ok(())
}

pub fn apply_compliance_profile(profile: ComplianceProfile) -> KernelResult<()> {
    if !PROCESS_READY.load(Ordering::Acquire)
        || profile.enterprise_compliance_hash == 0
        || (profile.region == ComplianceRegion::Eu && !profile.privacy_mode)
        || !profile.crypto_export_allowed && profile.region == ComplianceRegion::Us
    {
        return Err(KernelError::InvalidState);
    }

    COMPLIANCE_APPLIED.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn process_advanced_stats() -> (usize, usize, usize, usize, usize, usize, usize, usize, usize, usize, usize, usize) {
    (
        SERVICE_COUNT.load(Ordering::Acquire),
        PACKAGE_COUNT.load(Ordering::Acquire),
        USER_COUNT.load(Ordering::Acquire),
        SESSION_COUNT.load(Ordering::Acquire),
        LOG_COUNT.load(Ordering::Acquire),
        TRACE_COUNT.load(Ordering::Acquire),
        CRASH_DUMP_COUNT.load(Ordering::Acquire),
        UPDATE_COUNT.load(Ordering::Acquire),
        ROLLBACK_COUNT.load(Ordering::Acquire),
        INSTALL_COUNT.load(Ordering::Acquire),
        IAM_DENIALS.load(Ordering::Acquire),
        COMPLIANCE_APPLIED.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    PROCESS_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static PROCESS_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn scheduler_preempt_and_spawn_work() {
        let _guard = PROCESS_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_scheduler(4).expect("init");

        tick();
        tick();
        tick();
        assert!(!should_preempt());
        tick();
        assert!(should_preempt());

        let pid = spawn_minimal_task(1).expect("spawn");
        assert!(pid > 0);
    }

    #[test]
    fn product_os_userland_update_iam_observability_perf_and_compliance_flow() {
        let _guard = PROCESS_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_scheduler(8).expect("init");

        boot_userland_init(0x1, 0x2, 0x3).expect("userland");

        let pkg = install_package(0xAAAA, 10, true, Some(9)).expect("pkg");
        let plan = plan_atomic_update(pkg, 11, UpdateChannel::Stable).expect("plan");
        apply_atomic_update(plan).expect("apply");
        assert_eq!(rollback_update(pkg).expect("rollback"), 9);

        set_recovery_mode(RecoveryMode::SafeMode).expect("safe");
        assert_eq!(current_recovery_mode(), RecoveryMode::SafeMode);

        let user = create_user_account(UserRole::EnterpriseManaged, true, true).expect("user");
        assert!(open_session(user, 0x42, false).is_err());
        let sess = open_session(user, 0x42, true).expect("session");
        assert!(sess.active);

        let svc = start_service(0xBEEF, 3).expect("service");
        assert_eq!(svc.state, ServiceState::Running);

        log_event(1, 0x55).expect("log");
        trace_event(0x77, 1000).expect("trace");
        let dump = capture_crash_dump(svc.pid, 0xDEAD, 0x77, 4096).expect("dump");
        assert_eq!(dump.bytes, 4096);

        apply_perf_governor(PerfGovernor {
            numa_aware: true,
            io_tuned: true,
            power_saver: false,
            max_freq_percent: 90,
        })
        .expect("perf");

        apply_compliance_profile(ComplianceProfile {
            region: ComplianceRegion::Eu,
            crypto_export_allowed: true,
            privacy_mode: true,
            enterprise_compliance_hash: 0x1234,
        })
        .expect("compliance");

        let st = process_advanced_stats();
        assert!(st.0 >= 1);
        assert!(st.1 >= 1);
        assert!(st.2 >= 1);
        assert!(st.3 >= 1);
        assert!(st.4 >= 2);
        assert!(st.5 >= 2);
        assert!(st.6 >= 1);
        assert!(st.7 >= 1);
        assert!(st.8 >= 1);
        assert!(st.9 >= 1);
        assert!(st.10 >= 1);
        assert!(st.11 >= 1);
    }
}
