use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_COMPAT_TARGETS: usize = 4096;
pub const MAX_ROLLBACK_BATCH: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReleaseRing {
    Canary,
    Ring0,
    Ring1,
    Ring2,
    Global,
}

#[derive(Debug, Clone, Copy)]
pub struct CompatibilityTarget {
    pub hardware_hash: u64,
    pub driver_hash: u64,
    pub firmware_hash: u64,
    pub passed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SloTargets {
    pub availability_bps: u32,
    pub p95_boot_ms: u32,
    pub p95_login_ms: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct SloSample {
    pub availability_bps: u32,
    pub p95_boot_ms: u32,
    pub p95_login_ms: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ReleaseTrainStatus {
    pub ring: ReleaseRing,
    pub ring_advances: usize,
    pub canary_rejections: usize,
    pub rollback_events: usize,
    pub fleet_hosts_rolled_back: usize,
    pub slo_breaches: usize,
    pub compat_failures: usize,
}

static SRE_READY: AtomicBool = AtomicBool::new(false);
static CURRENT_RING: AtomicU32 = AtomicU32::new(ReleaseRing::Canary as u32);
static RING_ADVANCES: AtomicUsize = AtomicUsize::new(0);
static CANARY_REJECTIONS: AtomicUsize = AtomicUsize::new(0);
static ROLLBACK_EVENTS: AtomicUsize = AtomicUsize::new(0);
static FLEET_HOSTS_ROLLED_BACK: AtomicUsize = AtomicUsize::new(0);
static SLO_BREACHES: AtomicUsize = AtomicUsize::new(0);
static COMPAT_RUNS: AtomicUsize = AtomicUsize::new(0);
static COMPAT_FAILURES: AtomicUsize = AtomicUsize::new(0);
static PERF_BASELINE_BOOT_MS: AtomicU64 = AtomicU64::new(0);
static PERF_BASELINE_LOGIN_MS: AtomicU64 = AtomicU64::new(0);

pub fn init_sre_control_plane() -> KernelResult<()> {
    if SRE_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    CURRENT_RING.store(ReleaseRing::Canary as u32, Ordering::Release);
    RING_ADVANCES.store(0, Ordering::Release);
    CANARY_REJECTIONS.store(0, Ordering::Release);
    ROLLBACK_EVENTS.store(0, Ordering::Release);
    FLEET_HOSTS_ROLLED_BACK.store(0, Ordering::Release);
    SLO_BREACHES.store(0, Ordering::Release);
    COMPAT_RUNS.store(0, Ordering::Release);
    COMPAT_FAILURES.store(0, Ordering::Release);
    PERF_BASELINE_BOOT_MS.store(0, Ordering::Release);
    PERF_BASELINE_LOGIN_MS.store(0, Ordering::Release);
    Ok(())
}

pub fn set_perf_baseline(boot_ms: u32, login_ms: u32) -> KernelResult<()> {
    if !SRE_READY.load(Ordering::Acquire) || boot_ms == 0 || login_ms == 0 {
        return Err(KernelError::InvalidState);
    }

    PERF_BASELINE_BOOT_MS.store(boot_ms as u64, Ordering::Release);
    PERF_BASELINE_LOGIN_MS.store(login_ms as u64, Ordering::Release);
    Ok(())
}

pub fn perf_regression_gate(
    sample_boot_ms: u32,
    sample_login_ms: u32,
    max_regression_percent: u8,
) -> KernelResult<()> {
    if !SRE_READY.load(Ordering::Acquire)
        || sample_boot_ms == 0
        || sample_login_ms == 0
        || max_regression_percent == 0
    {
        return Err(KernelError::InvalidState);
    }

    let base_boot = PERF_BASELINE_BOOT_MS.load(Ordering::Acquire);
    let base_login = PERF_BASELINE_LOGIN_MS.load(Ordering::Acquire);
    if base_boot == 0 || base_login == 0 {
        return Err(KernelError::InvalidState);
    }

    let allowed_boot = base_boot + (base_boot * max_regression_percent as u64) / 100;
    let allowed_login = base_login + (base_login * max_regression_percent as u64) / 100;

    if sample_boot_ms as u64 > allowed_boot || sample_login_ms as u64 > allowed_login {
        SLO_BREACHES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    Ok(())
}

pub fn record_compatibility_result(target: CompatibilityTarget) -> KernelResult<()> {
    if !SRE_READY.load(Ordering::Acquire)
        || target.hardware_hash == 0
        || target.driver_hash == 0
        || target.firmware_hash == 0
        || COMPAT_RUNS.load(Ordering::Acquire) >= MAX_COMPAT_TARGETS
    {
        return Err(KernelError::InvalidState);
    }

    COMPAT_RUNS.fetch_add(1, Ordering::AcqRel);
    if !target.passed {
        COMPAT_FAILURES.fetch_add(1, Ordering::AcqRel);
    }
    Ok(())
}

pub fn evaluate_slo(targets: SloTargets, sample: SloSample) -> KernelResult<()> {
    if !SRE_READY.load(Ordering::Acquire)
        || targets.availability_bps < 9000
        || targets.p95_boot_ms == 0
        || targets.p95_login_ms == 0
    {
        return Err(KernelError::InvalidState);
    }

    let breached = sample.availability_bps < targets.availability_bps
        || sample.p95_boot_ms > targets.p95_boot_ms
        || sample.p95_login_ms > targets.p95_login_ms;

    if breached {
        SLO_BREACHES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    Ok(())
}

pub fn advance_release_ring(
    canary_error_bps: u32,
    max_allowed_error_bps: u32,
) -> KernelResult<ReleaseRing> {
    if !SRE_READY.load(Ordering::Acquire) || max_allowed_error_bps == 0 {
        return Err(KernelError::InvalidState);
    }

    if canary_error_bps > max_allowed_error_bps {
        CANARY_REJECTIONS.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    let next = match CURRENT_RING.load(Ordering::Acquire) {
        x if x == ReleaseRing::Canary as u32 => ReleaseRing::Ring0,
        x if x == ReleaseRing::Ring0 as u32 => ReleaseRing::Ring1,
        x if x == ReleaseRing::Ring1 as u32 => ReleaseRing::Ring2,
        _ => ReleaseRing::Global,
    };

    CURRENT_RING.store(next as u32, Ordering::Release);
    RING_ADVANCES.fetch_add(1, Ordering::AcqRel);
    Ok(next)
}

pub fn orchestrate_fleet_rollback(
    hosts: usize,
    failure_bps: u32,
    trigger_bps: u32,
) -> KernelResult<()> {
    if !SRE_READY.load(Ordering::Acquire)
        || hosts == 0
        || hosts > MAX_ROLLBACK_BATCH
        || trigger_bps == 0
        || failure_bps < trigger_bps
    {
        return Err(KernelError::InvalidState);
    }

    CURRENT_RING.store(ReleaseRing::Canary as u32, Ordering::Release);
    ROLLBACK_EVENTS.fetch_add(1, Ordering::AcqRel);
    FLEET_HOSTS_ROLLED_BACK.fetch_add(hosts, Ordering::AcqRel);
    Ok(())
}

pub fn release_train_status() -> ReleaseTrainStatus {
    let ring = match CURRENT_RING.load(Ordering::Acquire) {
        0 => ReleaseRing::Canary,
        1 => ReleaseRing::Ring0,
        2 => ReleaseRing::Ring1,
        3 => ReleaseRing::Ring2,
        _ => ReleaseRing::Global,
    };

    ReleaseTrainStatus {
        ring,
        ring_advances: RING_ADVANCES.load(Ordering::Acquire),
        canary_rejections: CANARY_REJECTIONS.load(Ordering::Acquire),
        rollback_events: ROLLBACK_EVENTS.load(Ordering::Acquire),
        fleet_hosts_rolled_back: FLEET_HOSTS_ROLLED_BACK.load(Ordering::Acquire),
        slo_breaches: SLO_BREACHES.load(Ordering::Acquire),
        compat_failures: COMPAT_FAILURES.load(Ordering::Acquire),
    }
}

#[cfg(test)]
pub fn reset_for_tests() {
    SRE_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static SRE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn release_train_and_rollback_flow() {
        let _guard = SRE_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_sre_control_plane().expect("init");
        set_perf_baseline(500, 120).expect("baseline");

        advance_release_ring(5, 10).expect("ring0");
        advance_release_ring(6, 10).expect("ring1");
        assert!(advance_release_ring(15, 10).is_err());

        orchestrate_fleet_rollback(1200, 30, 20).expect("rollback");
        let st = release_train_status();
        assert_eq!(st.ring, ReleaseRing::Canary);
        assert_eq!(st.rollback_events, 1);
        assert_eq!(st.fleet_hosts_rolled_back, 1200);
        assert_eq!(st.canary_rejections, 1);
    }

    #[test]
    fn chaos_soak_perf_and_compat_matrix() {
        let _guard = SRE_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_sre_control_plane().expect("init");
        set_perf_baseline(600, 140).expect("baseline");

        // Fault injection/chaos: deterministic mixed pass/fail events.
        for i in 1..=512u64 {
            let passed = i % 17 != 0;
            let _ = record_compatibility_result(CompatibilityTarget {
                hardware_hash: i,
                driver_hash: i.rotate_left(5),
                firmware_hash: i.rotate_left(9),
                passed,
            });
        }

        // Stress/soak: many stable SLO samples.
        let targets = SloTargets {
            availability_bps: 9990,
            p95_boot_ms: 800,
            p95_login_ms: 250,
        };
        for _ in 0..20_000 {
            evaluate_slo(
                targets,
                SloSample {
                    availability_bps: 9995,
                    p95_boot_ms: 700,
                    p95_login_ms: 200,
                },
            )
            .expect("slo");
        }

        perf_regression_gate(630, 145, 10).expect("perf gate");
        assert!(perf_regression_gate(900, 300, 10).is_err());

        let st = release_train_status();
        assert!(st.compat_failures > 0);
        assert!(st.slo_breaches >= 1);
    }
}
