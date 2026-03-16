use crate::{ipc, network, process, security, vm, KernelError, KernelResult};
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const ABI_LTS_MAJOR: u16 = 1;
pub const ABI_LTS_MINOR_MIN: u16 = 0;
pub const ABI_LTS_MINOR_MAX: u16 = 12;
pub const ABI_MAX_DEPRECATED: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Syscall {
    Yield = 0,
    Spawn = 1,
    CapabilityCheck = 2,

    FsOpen = 10,
    FsClose = 11,
    FsRead = 12,
    FsWrite = 13,
    FsMmap = 14,
    FsFsync = 15,

    SockOpen = 30,
    SockBind = 31,
    SockListen = 32,
    SockAccept = 33,
    SockConnect = 34,
    SockSend = 35,
    SockRecv = 36,

    TimerCreate = 50,
    TimerSet = 51,
    TimerCancel = 52,

    ProcessFork = 70,
    ProcessExec = 71,
    ProcessExit = 72,
    ThreadCreate = 73,
    ThreadJoin = 74,
    SignalSend = 75,
    SignalMask = 76,

    VmMap = 90,
    VmProtect = 91,
    VmUnmap = 92,

    EventCreate = 110,
    EventWait = 111,
    EventSignal = 112,

    IpcSend = 130,
    IpcRecv = 131,
    IpcWait = 132,

    PerfCounterRead = 150,
    PerfTraceBegin = 151,
    PerfTraceEnd = 152,

    SandboxEnter = 170,
    SandboxPolicy = 171,

    CompatQuery = 190,
    CompatNegotiate = 191,
    CompatDeprecation = 192,
}

#[derive(Debug, Clone, Copy)]
pub struct SyscallArgs {
    pub a0: usize,
    pub a1: usize,
    pub a2: usize,
    pub a3: usize,
    pub a4: usize,
    pub a5: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct AbiVersion {
    pub major: u16,
    pub minor: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct AbiContract {
    pub version: AbiVersion,
    pub lts_until_epoch: u32,
    pub deprecation_epoch: Option<u32>,
    pub stable: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DeprecationNotice {
    pub syscall: Syscall,
    pub deprecated_since: u32,
    pub removal_epoch: u32,
}

static ABI_CURRENT_MAJOR: AtomicU16 = AtomicU16::new(ABI_LTS_MAJOR);
static ABI_CURRENT_MINOR: AtomicU16 = AtomicU16::new(ABI_LTS_MINOR_MAX);
static ABI_LTS_UNTIL: AtomicU32 = AtomicU32::new(203012);
static ABI_NEGOTIATIONS: AtomicUsize = AtomicUsize::new(0);
static ABI_NEGOTIATION_FAILS: AtomicUsize = AtomicUsize::new(0);
static ABI_DEPRECATIONS: AtomicUsize = AtomicUsize::new(0);

static SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);
static FS_CALLS: AtomicU64 = AtomicU64::new(0);
static NET_CALLS: AtomicU64 = AtomicU64::new(0);
static TIMER_CALLS: AtomicU64 = AtomicU64::new(0);
static PROC_CALLS: AtomicU64 = AtomicU64::new(0);
static VM_CALLS: AtomicU64 = AtomicU64::new(0);
static EVENT_CALLS: AtomicU64 = AtomicU64::new(0);
static IPC_CALLS: AtomicU64 = AtomicU64::new(0);
static PERF_CALLS: AtomicU64 = AtomicU64::new(0);
static SANDBOX_CALLS: AtomicU64 = AtomicU64::new(0);
static COMPAT_CALLS: AtomicU64 = AtomicU64::new(0);

fn nonzero(v: usize) -> KernelResult<()> {
    if v == 0 {
        return Err(KernelError::InvalidState);
    }
    Ok(())
}

fn bump(group: &AtomicU64) {
    SYSCALL_COUNT.fetch_add(1, Ordering::AcqRel);
    group.fetch_add(1, Ordering::AcqRel);
}

pub fn negotiate_abi(contract: AbiContract) -> KernelResult<()> {
    ABI_NEGOTIATIONS.fetch_add(1, Ordering::AcqRel);

    let in_lts = contract.version.major == ABI_LTS_MAJOR
        && contract.version.minor >= ABI_LTS_MINOR_MIN
        && contract.version.minor <= ABI_LTS_MINOR_MAX;

    if !contract.stable || !in_lts || contract.lts_until_epoch < ABI_LTS_UNTIL.load(Ordering::Acquire) {
        ABI_NEGOTIATION_FAILS.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    ABI_CURRENT_MAJOR.store(contract.version.major, Ordering::Release);
    ABI_CURRENT_MINOR.store(contract.version.minor, Ordering::Release);
    ABI_LTS_UNTIL.store(contract.lts_until_epoch, Ordering::Release);
    Ok(())
}

pub fn register_deprecation(notice: DeprecationNotice, now_epoch: u32) -> KernelResult<()> {
    if now_epoch == 0
        || notice.removal_epoch <= notice.deprecated_since
        || now_epoch < notice.deprecated_since
        || ABI_DEPRECATIONS.load(Ordering::Acquire) >= ABI_MAX_DEPRECATED
    {
        return Err(KernelError::InvalidState);
    }

    ABI_DEPRECATIONS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn dispatch(call: Syscall, args: SyscallArgs) -> KernelResult<usize> {
    match call {
        Syscall::Yield => {
            bump(&PROC_CALLS);
            process::tick();
            Ok(0)
        }
        Syscall::Spawn => {
            bump(&PROC_CALLS);
            let pid = process::spawn_minimal_task(args.a0)?;
            Ok(pid as usize)
        }
        Syscall::CapabilityCheck => {
            bump(&SANDBOX_CALLS);
            security::validate_capability(args.a0 as u8)?;
            Ok(1)
        }

        Syscall::FsOpen | Syscall::FsClose | Syscall::FsRead | Syscall::FsWrite | Syscall::FsMmap | Syscall::FsFsync => {
            bump(&FS_CALLS);
            nonzero(args.a0)?;
            Ok(args.a0)
        }

        Syscall::SockOpen
        | Syscall::SockBind
        | Syscall::SockListen
        | Syscall::SockAccept
        | Syscall::SockConnect
        | Syscall::SockSend
        | Syscall::SockRecv => {
            bump(&NET_CALLS);
            nonzero(args.a0)?;
            let _ = network::net_stats();
            Ok(args.a0 ^ args.a1)
        }

        Syscall::TimerCreate | Syscall::TimerSet | Syscall::TimerCancel => {
            bump(&TIMER_CALLS);
            nonzero(args.a0)?;
            Ok(args.a0 + args.a1)
        }

        Syscall::ProcessFork | Syscall::ProcessExec | Syscall::ProcessExit | Syscall::ThreadCreate | Syscall::ThreadJoin | Syscall::SignalSend | Syscall::SignalMask => {
            bump(&PROC_CALLS);
            nonzero(args.a0)?;
            Ok(args.a0)
        }

        Syscall::VmMap | Syscall::VmProtect | Syscall::VmUnmap => {
            bump(&VM_CALLS);
            nonzero(args.a0)?;
            let _ = vm::vm_stats();
            Ok(args.a0)
        }

        Syscall::EventCreate | Syscall::EventWait | Syscall::EventSignal => {
            bump(&EVENT_CALLS);
            nonzero(args.a0)?;
            Ok(args.a0)
        }

        Syscall::IpcSend | Syscall::IpcRecv | Syscall::IpcWait => {
            bump(&IPC_CALLS);
            nonzero(args.a0)?;
            let _ = ipc::ipc_stats();
            Ok(args.a0)
        }

        Syscall::PerfCounterRead | Syscall::PerfTraceBegin | Syscall::PerfTraceEnd => {
            bump(&PERF_CALLS);
            nonzero(args.a0)?;
            Ok(args.a0 + args.a1 + args.a2)
        }

        Syscall::SandboxEnter | Syscall::SandboxPolicy => {
            bump(&SANDBOX_CALLS);
            nonzero(args.a0)?;
            Ok(args.a0)
        }

        Syscall::CompatQuery => {
            bump(&COMPAT_CALLS);
            let major = ABI_CURRENT_MAJOR.load(Ordering::Acquire) as usize;
            let minor = ABI_CURRENT_MINOR.load(Ordering::Acquire) as usize;
            Ok((major << 16) | minor)
        }
        Syscall::CompatNegotiate => {
            bump(&COMPAT_CALLS);
            let contract = AbiContract {
                version: AbiVersion {
                    major: args.a0 as u16,
                    minor: args.a1 as u16,
                },
                lts_until_epoch: args.a2 as u32,
                deprecation_epoch: if args.a3 == 0 { None } else { Some(args.a3 as u32) },
                stable: args.a4 != 0,
            };
            negotiate_abi(contract)?;
            Ok(1)
        }
        Syscall::CompatDeprecation => {
            bump(&COMPAT_CALLS);
            register_deprecation(
                DeprecationNotice {
                    syscall: from_raw(args.a0 as u16)?,
                    deprecated_since: args.a1 as u32,
                    removal_epoch: args.a2 as u32,
                },
                args.a3 as u32,
            )?;
            Ok(1)
        }
    }
}

pub fn from_raw(num: u16) -> KernelResult<Syscall> {
    match num {
        0 => Ok(Syscall::Yield),
        1 => Ok(Syscall::Spawn),
        2 => Ok(Syscall::CapabilityCheck),
        10 => Ok(Syscall::FsOpen),
        11 => Ok(Syscall::FsClose),
        12 => Ok(Syscall::FsRead),
        13 => Ok(Syscall::FsWrite),
        14 => Ok(Syscall::FsMmap),
        15 => Ok(Syscall::FsFsync),
        30 => Ok(Syscall::SockOpen),
        31 => Ok(Syscall::SockBind),
        32 => Ok(Syscall::SockListen),
        33 => Ok(Syscall::SockAccept),
        34 => Ok(Syscall::SockConnect),
        35 => Ok(Syscall::SockSend),
        36 => Ok(Syscall::SockRecv),
        50 => Ok(Syscall::TimerCreate),
        51 => Ok(Syscall::TimerSet),
        52 => Ok(Syscall::TimerCancel),
        70 => Ok(Syscall::ProcessFork),
        71 => Ok(Syscall::ProcessExec),
        72 => Ok(Syscall::ProcessExit),
        73 => Ok(Syscall::ThreadCreate),
        74 => Ok(Syscall::ThreadJoin),
        75 => Ok(Syscall::SignalSend),
        76 => Ok(Syscall::SignalMask),
        90 => Ok(Syscall::VmMap),
        91 => Ok(Syscall::VmProtect),
        92 => Ok(Syscall::VmUnmap),
        110 => Ok(Syscall::EventCreate),
        111 => Ok(Syscall::EventWait),
        112 => Ok(Syscall::EventSignal),
        130 => Ok(Syscall::IpcSend),
        131 => Ok(Syscall::IpcRecv),
        132 => Ok(Syscall::IpcWait),
        150 => Ok(Syscall::PerfCounterRead),
        151 => Ok(Syscall::PerfTraceBegin),
        152 => Ok(Syscall::PerfTraceEnd),
        170 => Ok(Syscall::SandboxEnter),
        171 => Ok(Syscall::SandboxPolicy),
        190 => Ok(Syscall::CompatQuery),
        191 => Ok(Syscall::CompatNegotiate),
        192 => Ok(Syscall::CompatDeprecation),
        _ => Err(KernelError::InvalidState),
    }
}

pub fn syscall_stats() -> (u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) {
    (
        SYSCALL_COUNT.load(Ordering::Acquire),
        FS_CALLS.load(Ordering::Acquire),
        NET_CALLS.load(Ordering::Acquire),
        TIMER_CALLS.load(Ordering::Acquire),
        PROC_CALLS.load(Ordering::Acquire),
        VM_CALLS.load(Ordering::Acquire),
        EVENT_CALLS.load(Ordering::Acquire),
        IPC_CALLS.load(Ordering::Acquire),
        PERF_CALLS.load(Ordering::Acquire),
        SANDBOX_CALLS.load(Ordering::Acquire),
        COMPAT_CALLS.load(Ordering::Acquire),
    )
}

pub fn abi_stats() -> (u16, u16, u32, usize, usize, usize) {
    (
        ABI_CURRENT_MAJOR.load(Ordering::Acquire),
        ABI_CURRENT_MINOR.load(Ordering::Acquire),
        ABI_LTS_UNTIL.load(Ordering::Acquire),
        ABI_NEGOTIATIONS.load(Ordering::Acquire),
        ABI_NEGOTIATION_FAILS.load(Ordering::Acquire),
        ABI_DEPRECATIONS.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    ABI_CURRENT_MAJOR.store(ABI_LTS_MAJOR, Ordering::Release);
    ABI_CURRENT_MINOR.store(ABI_LTS_MINOR_MAX, Ordering::Release);
    ABI_LTS_UNTIL.store(203012, Ordering::Release);
    ABI_NEGOTIATIONS.store(0, Ordering::Release);
    ABI_NEGOTIATION_FAILS.store(0, Ordering::Release);
    ABI_DEPRECATIONS.store(0, Ordering::Release);

    SYSCALL_COUNT.store(0, Ordering::Release);
    FS_CALLS.store(0, Ordering::Release);
    NET_CALLS.store(0, Ordering::Release);
    TIMER_CALLS.store(0, Ordering::Release);
    PROC_CALLS.store(0, Ordering::Release);
    VM_CALLS.store(0, Ordering::Release);
    EVENT_CALLS.store(0, Ordering::Release);
    IPC_CALLS.store(0, Ordering::Release);
    PERF_CALLS.store(0, Ordering::Release);
    SANDBOX_CALLS.store(0, Ordering::Release);
    COMPAT_CALLS.store(0, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static SYSCALL_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn args(a0: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> SyscallArgs {
        SyscallArgs { a0, a1, a2, a3, a4, a5 }
    }

    #[test]
    fn syscall_coverage_and_abi_lts_flow() {
        let _guard = SYSCALL_TEST_LOCK.lock().expect("lock");
        reset_for_tests();

        dispatch(Syscall::Yield, args(1, 0, 0, 0, 0, 0)).expect("yield");
        dispatch(Syscall::CapabilityCheck, args(1, 0, 0, 0, 0, 0)).expect("cap");
        dispatch(Syscall::FsOpen, args(1, 0, 0, 0, 0, 0)).expect("fs");
        dispatch(Syscall::SockSend, args(1, 2, 0, 0, 0, 0)).expect("sock");
        dispatch(Syscall::TimerSet, args(1, 10, 0, 0, 0, 0)).expect("timer");
        dispatch(Syscall::ProcessExec, args(1, 0, 0, 0, 0, 0)).expect("proc2");
        dispatch(Syscall::VmMap, args(1, 0, 0, 0, 0, 0)).expect("vm");
        dispatch(Syscall::EventWait, args(1, 0, 0, 0, 0, 0)).expect("event");
        dispatch(Syscall::IpcSend, args(1, 0, 0, 0, 0, 0)).expect("ipc");
        dispatch(Syscall::PerfCounterRead, args(1, 2, 3, 0, 0, 0)).expect("perf");
        dispatch(Syscall::SandboxEnter, args(1, 0, 0, 0, 0, 0)).expect("sbox");

        dispatch(Syscall::CompatNegotiate, args(1, 10, 203512, 0, 1, 0)).expect("neg");
        let abi = dispatch(Syscall::CompatQuery, args(0, 0, 0, 0, 0, 0)).expect("query");
        assert_eq!(abi, (1usize << 16) | 10usize);

        dispatch(Syscall::CompatDeprecation, args(35, 203001, 203501, 203100, 0, 0)).expect("depr");

        let ss = syscall_stats();
        assert!(ss.0 >= 13);
        assert!(ss.1 >= 1);
        assert!(ss.2 >= 1);
        assert!(ss.10 >= 3);

        let as_ = abi_stats();
        assert_eq!(as_.0, 1);
        assert_eq!(as_.1, 10);
        assert!(as_.3 >= 1);
        assert_eq!(as_.4, 0);
        assert!(as_.5 >= 1);
    }
}
