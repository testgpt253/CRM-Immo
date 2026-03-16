use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_SERVICES: usize = 4096;
pub const MAX_SESSIONS: usize = 8192;
pub const MAX_SHELL_COMMANDS: usize = 65535;
pub const MAX_RUNTIME_STACKS: usize = 1024;
pub const MAX_COMPAT_APPS: usize = 32768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceState {
    Inactive,
    Starting,
    Running,
    Degraded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RuntimeStack {
    Native,
    Posix,
    WinCompat,
    Wasm,
}

#[derive(Debug, Clone, Copy)]
pub struct InitDaemon {
    pub pid: u32,
    pub policy_hash: u64,
    pub running: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ServiceUnit {
    pub id: u32,
    pub name_hash: u64,
    pub state: ServiceState,
    pub restart_limit: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct ShellSession {
    pub id: u32,
    pub user_hash: u64,
    pub tty_hash: u64,
    pub interactive: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ToolchainRuntime {
    pub stack: RuntimeStack,
    pub compiler_hash: u64,
    pub linker_hash: u64,
    pub package_mgr_hash: u64,
    pub ux_bundle_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct CompatQaBatch {
    pub apps_tested: u32,
    pub passed: u32,
    pub failed: u32,
    pub coverage_hash: u64,
}

static USERLAND_READY: AtomicBool = AtomicBool::new(false);
static INIT_RUNNING: AtomicBool = AtomicBool::new(false);

static NEXT_SERVICE: AtomicU32 = AtomicU32::new(1);
static NEXT_SESSION: AtomicU32 = AtomicU32::new(1);

static SERVICE_COUNT: AtomicUsize = AtomicUsize::new(0);
static SESSION_COUNT: AtomicUsize = AtomicUsize::new(0);
static SHELL_COMMAND_COUNT: AtomicUsize = AtomicUsize::new(0);
static RUNTIME_STACK_COUNT: AtomicUsize = AtomicUsize::new(0);
static QA_BATCH_COUNT: AtomicUsize = AtomicUsize::new(0);
static QA_APPS_TESTED: AtomicUsize = AtomicUsize::new(0);
static QA_APPS_PASSED: AtomicUsize = AtomicUsize::new(0);
static QA_APPS_FAILED: AtomicUsize = AtomicUsize::new(0);
static SERVICE_RESTARTS: AtomicUsize = AtomicUsize::new(0);
static SERVICE_FAILURES: AtomicUsize = AtomicUsize::new(0);
static UX_EVENTS: AtomicU64 = AtomicU64::new(0);

pub fn init_userland_plane() -> KernelResult<()> {
    if USERLAND_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    INIT_RUNNING.store(false, Ordering::Release);
    NEXT_SERVICE.store(1, Ordering::Release);
    NEXT_SESSION.store(1, Ordering::Release);
    SERVICE_COUNT.store(0, Ordering::Release);
    SESSION_COUNT.store(0, Ordering::Release);
    SHELL_COMMAND_COUNT.store(0, Ordering::Release);
    RUNTIME_STACK_COUNT.store(0, Ordering::Release);
    QA_BATCH_COUNT.store(0, Ordering::Release);
    QA_APPS_TESTED.store(0, Ordering::Release);
    QA_APPS_PASSED.store(0, Ordering::Release);
    QA_APPS_FAILED.store(0, Ordering::Release);
    SERVICE_RESTARTS.store(0, Ordering::Release);
    SERVICE_FAILURES.store(0, Ordering::Release);
    UX_EVENTS.store(0, Ordering::Release);
    Ok(())
}

pub fn start_init_daemon(pid: u32, policy_hash: u64) -> KernelResult<InitDaemon> {
    if !USERLAND_READY.load(Ordering::Acquire) || pid == 0 || policy_hash == 0 || INIT_RUNNING.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    Ok(InitDaemon {
        pid,
        policy_hash,
        running: true,
    })
}

pub fn register_service(name_hash: u64, restart_limit: u8) -> KernelResult<ServiceUnit> {
    if !INIT_RUNNING.load(Ordering::Acquire)
        || name_hash == 0
        || restart_limit == 0
        || SERVICE_COUNT.load(Ordering::Acquire) >= MAX_SERVICES
    {
        return Err(KernelError::InvalidState);
    }

    let id = NEXT_SERVICE.fetch_add(1, Ordering::AcqRel);
    SERVICE_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(ServiceUnit {
        id,
        name_hash,
        state: ServiceState::Starting,
        restart_limit,
    })
}

pub fn service_transition(service: &mut ServiceUnit, to: ServiceState) -> KernelResult<()> {
    if !INIT_RUNNING.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    let valid = matches!(
        (service.state, to),
        (ServiceState::Starting, ServiceState::Running)
            | (ServiceState::Running, ServiceState::Degraded)
            | (ServiceState::Degraded, ServiceState::Running)
            | (ServiceState::Running, ServiceState::Failed)
            | (ServiceState::Degraded, ServiceState::Failed)
            | (_, ServiceState::Inactive)
    );

    if !valid {
        return Err(KernelError::InvalidState);
    }

    if to == ServiceState::Failed {
        SERVICE_FAILURES.fetch_add(1, Ordering::AcqRel);
    }

    service.state = to;
    Ok(())
}

pub fn restart_service(service: &mut ServiceUnit) -> KernelResult<()> {
    if !INIT_RUNNING.load(Ordering::Acquire) || service.restart_limit == 0 {
        return Err(KernelError::InvalidState);
    }

    service.restart_limit -= 1;
    service.state = ServiceState::Starting;
    SERVICE_RESTARTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn open_shell_session(user_hash: u64, tty_hash: u64, interactive: bool) -> KernelResult<ShellSession> {
    if !INIT_RUNNING.load(Ordering::Acquire)
        || user_hash == 0
        || tty_hash == 0
        || SESSION_COUNT.load(Ordering::Acquire) >= MAX_SESSIONS
    {
        return Err(KernelError::InvalidState);
    }

    let id = NEXT_SESSION.fetch_add(1, Ordering::AcqRel);
    SESSION_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(ShellSession {
        id,
        user_hash,
        tty_hash,
        interactive,
    })
}

pub fn execute_shell_command(_session: ShellSession, command_hash: u64, argv_hash: u64) -> KernelResult<u32> {
    if !INIT_RUNNING.load(Ordering::Acquire)
        || command_hash == 0
        || argv_hash == 0
        || SHELL_COMMAND_COUNT.load(Ordering::Acquire) >= MAX_SHELL_COMMANDS
    {
        return Err(KernelError::InvalidState);
    }

    SHELL_COMMAND_COUNT.fetch_add(1, Ordering::AcqRel);
    UX_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok((command_hash ^ argv_hash) as u32)
}

pub fn register_toolchain_runtime(stack: RuntimeStack, compiler_hash: u64, linker_hash: u64, package_mgr_hash: u64, ux_bundle_hash: u64) -> KernelResult<ToolchainRuntime> {
    if !INIT_RUNNING.load(Ordering::Acquire)
        || compiler_hash == 0
        || linker_hash == 0
        || package_mgr_hash == 0
        || ux_bundle_hash == 0
        || RUNTIME_STACK_COUNT.load(Ordering::Acquire) >= MAX_RUNTIME_STACKS
    {
        return Err(KernelError::InvalidState);
    }

    RUNTIME_STACK_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(ToolchainRuntime {
        stack,
        compiler_hash,
        linker_hash,
        package_mgr_hash,
        ux_bundle_hash,
    })
}

pub fn run_compat_qa_batch(apps_tested: u32, passed: u32, coverage_hash: u64) -> KernelResult<CompatQaBatch> {
    if !INIT_RUNNING.load(Ordering::Acquire)
        || apps_tested == 0
        || apps_tested as usize > MAX_COMPAT_APPS
        || passed > apps_tested
        || coverage_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    let failed = apps_tested - passed;
    QA_BATCH_COUNT.fetch_add(1, Ordering::AcqRel);
    QA_APPS_TESTED.fetch_add(apps_tested as usize, Ordering::AcqRel);
    QA_APPS_PASSED.fetch_add(passed as usize, Ordering::AcqRel);
    QA_APPS_FAILED.fetch_add(failed as usize, Ordering::AcqRel);

    Ok(CompatQaBatch {
        apps_tested,
        passed,
        failed,
        coverage_hash,
    })
}

pub fn userland_stats() -> (usize, usize, usize, usize, usize, usize, usize, usize, usize, u64) {
    (
        SERVICE_COUNT.load(Ordering::Acquire),
        SESSION_COUNT.load(Ordering::Acquire),
        SHELL_COMMAND_COUNT.load(Ordering::Acquire),
        RUNTIME_STACK_COUNT.load(Ordering::Acquire),
        QA_BATCH_COUNT.load(Ordering::Acquire),
        QA_APPS_TESTED.load(Ordering::Acquire),
        QA_APPS_PASSED.load(Ordering::Acquire),
        QA_APPS_FAILED.load(Ordering::Acquire),
        SERVICE_RESTARTS.load(Ordering::Acquire),
        UX_EVENTS.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    USERLAND_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static USERLAND_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn init_service_shell_runtime_and_qa_flow() {
        let _guard = USERLAND_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_userland_plane().expect("init");

        let _init = start_init_daemon(1, 0xAABB).expect("initd");

        let mut svc = register_service(0x1001, 2).expect("svc");
        service_transition(&mut svc, ServiceState::Running).expect("run");
        service_transition(&mut svc, ServiceState::Failed).expect("fail");
        restart_service(&mut svc).expect("restart");
        service_transition(&mut svc, ServiceState::Running).expect("run2");

        let sh = open_shell_session(0x2002, 0x3003, true).expect("shell");
        let cmd = execute_shell_command(sh, 0x4444, 0x5555).expect("cmd");
        assert!(cmd != 0);

        let rt = register_toolchain_runtime(RuntimeStack::Native, 0x11, 0x22, 0x33, 0x44).expect("rt");
        assert_eq!(rt.stack, RuntimeStack::Native);

        let qa = run_compat_qa_batch(10_000, 9_700, 0xDEAD).expect("qa");
        assert_eq!(qa.failed, 300);

        let st = userland_stats();
        assert_eq!(st.0, 1);
        assert_eq!(st.1, 1);
        assert_eq!(st.2, 1);
        assert_eq!(st.3, 1);
        assert_eq!(st.4, 1);
        assert_eq!(st.5, 10_000);
        assert_eq!(st.6, 9_700);
        assert_eq!(st.7, 300);
        assert_eq!(st.8, 1);
        assert!(st.9 >= 1);
    }
}
