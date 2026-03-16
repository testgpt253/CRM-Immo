use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_CERT_MATRIX_RUNS: usize = 65_536;
pub const MAX_OEM_PROGRAMS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FirmwareType {
    Bios,
    Uefi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CertificationTier {
    Lab,
    OemPreload,
    OemProduction,
}

#[derive(Debug, Clone, Copy)]
pub struct HardwareMatrixTarget {
    pub machine_hash: u64,
    pub firmware_hash: u64,
    pub bios_uefi_version_hash: u64,
    pub gpu_hash: u64,
    pub nic_hash: u64,
    pub storage_hash: u64,
    pub dock_hash: u64,
    pub firmware_type: FirmwareType,
}

#[derive(Debug, Clone, Copy)]
pub struct ValidationSuite {
    pub sleep_resume_cycles: u16,
    pub hotplug_cycles: u16,
    pub power_state_transitions: u16,
    pub include_gpu_stress: bool,
    pub include_nic_stress: bool,
    pub include_storage_stress: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct MatrixRunResult {
    pub passed: bool,
    pub sleep_resume_failures: u16,
    pub hotplug_failures: u16,
    pub power_state_failures: u16,
    pub driver_failures: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct OemQualificationRecord {
    pub oem_hash: u64,
    pub odm_hash: u64,
    pub platform_hash: u64,
    pub tier: CertificationTier,
    pub waiver_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PlatformCertificationStatus {
    pub matrix_runs: usize,
    pub matrix_passes: usize,
    pub matrix_failures: usize,
    pub firmware_variants: usize,
    pub sleep_resume_failures: usize,
    pub hotplug_failures: usize,
    pub power_state_failures: usize,
    pub driver_failures: usize,
    pub oem_programs: usize,
    pub odm_programs: usize,
    pub certified_platforms: usize,
}

static PLATFORM_CERT_READY: AtomicBool = AtomicBool::new(false);
static MATRIX_RUNS: AtomicUsize = AtomicUsize::new(0);
static MATRIX_PASSES: AtomicUsize = AtomicUsize::new(0);
static MATRIX_FAILURES: AtomicUsize = AtomicUsize::new(0);
static FIRMWARE_VARIANTS: AtomicUsize = AtomicUsize::new(0);
static SLEEP_RESUME_FAILURES: AtomicUsize = AtomicUsize::new(0);
static HOTPLUG_FAILURES: AtomicUsize = AtomicUsize::new(0);
static POWER_STATE_FAILURES: AtomicUsize = AtomicUsize::new(0);
static DRIVER_FAILURES: AtomicUsize = AtomicUsize::new(0);
static OEM_PROGRAMS: AtomicUsize = AtomicUsize::new(0);
static ODM_PROGRAMS: AtomicUsize = AtomicUsize::new(0);
static CERTIFIED_PLATFORMS: AtomicUsize = AtomicUsize::new(0);
static LAST_MATRIX_HASH: AtomicU64 = AtomicU64::new(0);
static LAST_FIRMWARE_KIND: AtomicU32 = AtomicU32::new(FirmwareType::Uefi as u32);

pub fn init_platform_cert_program() -> KernelResult<()> {
    if PLATFORM_CERT_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    MATRIX_RUNS.store(0, Ordering::Release);
    MATRIX_PASSES.store(0, Ordering::Release);
    MATRIX_FAILURES.store(0, Ordering::Release);
    FIRMWARE_VARIANTS.store(0, Ordering::Release);
    SLEEP_RESUME_FAILURES.store(0, Ordering::Release);
    HOTPLUG_FAILURES.store(0, Ordering::Release);
    POWER_STATE_FAILURES.store(0, Ordering::Release);
    DRIVER_FAILURES.store(0, Ordering::Release);
    OEM_PROGRAMS.store(0, Ordering::Release);
    ODM_PROGRAMS.store(0, Ordering::Release);
    CERTIFIED_PLATFORMS.store(0, Ordering::Release);
    LAST_MATRIX_HASH.store(0, Ordering::Release);
    LAST_FIRMWARE_KIND.store(FirmwareType::Uefi as u32, Ordering::Release);
    Ok(())
}

pub fn run_hardware_compat_lab(
    target: HardwareMatrixTarget,
    suite: ValidationSuite,
    result: MatrixRunResult,
) -> KernelResult<()> {
    if !PLATFORM_CERT_READY.load(Ordering::Acquire)
        || target.machine_hash == 0
        || target.firmware_hash == 0
        || target.bios_uefi_version_hash == 0
        || target.gpu_hash == 0
        || target.nic_hash == 0
        || target.storage_hash == 0
        || target.dock_hash == 0
        || suite.sleep_resume_cycles == 0
        || suite.hotplug_cycles == 0
        || suite.power_state_transitions == 0
        || MATRIX_RUNS.load(Ordering::Acquire) >= MAX_CERT_MATRIX_RUNS
    {
        return Err(KernelError::InvalidState);
    }

    MATRIX_RUNS.fetch_add(1, Ordering::AcqRel);
    FIRMWARE_VARIANTS.fetch_add(1, Ordering::AcqRel);
    LAST_FIRMWARE_KIND.store(target.firmware_type as u32, Ordering::Release);

    let matrix_hash = target.machine_hash
        ^ target.firmware_hash.rotate_left(9)
        ^ target.bios_uefi_version_hash.rotate_left(17)
        ^ target.gpu_hash.rotate_left(23)
        ^ target.nic_hash.rotate_left(31)
        ^ target.storage_hash.rotate_left(41)
        ^ target.dock_hash.rotate_left(47)
        ^ suite.sleep_resume_cycles as u64
        ^ (suite.hotplug_cycles as u64).rotate_left(7)
        ^ (suite.power_state_transitions as u64).rotate_left(13);
    LAST_MATRIX_HASH.store(matrix_hash, Ordering::Release);

    if !result.passed {
        MATRIX_FAILURES.fetch_add(1, Ordering::AcqRel);
    } else {
        MATRIX_PASSES.fetch_add(1, Ordering::AcqRel);
    }

    SLEEP_RESUME_FAILURES.fetch_add(result.sleep_resume_failures as usize, Ordering::AcqRel);
    HOTPLUG_FAILURES.fetch_add(result.hotplug_failures as usize, Ordering::AcqRel);
    POWER_STATE_FAILURES.fetch_add(result.power_state_failures as usize, Ordering::AcqRel);
    DRIVER_FAILURES.fetch_add(result.driver_failures as usize, Ordering::AcqRel);

    if (suite.include_gpu_stress || suite.include_nic_stress || suite.include_storage_stress)
        && result.driver_failures > 0
    {
        MATRIX_FAILURES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    Ok(())
}

pub fn qualify_oem_odm(record: OemQualificationRecord) -> KernelResult<()> {
    if !PLATFORM_CERT_READY.load(Ordering::Acquire)
        || record.oem_hash == 0
        || record.odm_hash == 0
        || record.platform_hash == 0
        || OEM_PROGRAMS.load(Ordering::Acquire) >= MAX_OEM_PROGRAMS
    {
        return Err(KernelError::InvalidState);
    }

    OEM_PROGRAMS.fetch_add(1, Ordering::AcqRel);
    ODM_PROGRAMS.fetch_add(1, Ordering::AcqRel);

    if record.tier == CertificationTier::Lab {
        return Ok(());
    }

    if LAST_MATRIX_HASH.load(Ordering::Acquire) == 0 {
        return Err(KernelError::InvalidState);
    }

    if record.waiver_hash == 0 && MATRIX_FAILURES.load(Ordering::Acquire) > 0 {
        return Err(KernelError::InvalidState);
    }

    CERTIFIED_PLATFORMS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn platform_cert_status() -> PlatformCertificationStatus {
    PlatformCertificationStatus {
        matrix_runs: MATRIX_RUNS.load(Ordering::Acquire),
        matrix_passes: MATRIX_PASSES.load(Ordering::Acquire),
        matrix_failures: MATRIX_FAILURES.load(Ordering::Acquire),
        firmware_variants: FIRMWARE_VARIANTS.load(Ordering::Acquire),
        sleep_resume_failures: SLEEP_RESUME_FAILURES.load(Ordering::Acquire),
        hotplug_failures: HOTPLUG_FAILURES.load(Ordering::Acquire),
        power_state_failures: POWER_STATE_FAILURES.load(Ordering::Acquire),
        driver_failures: DRIVER_FAILURES.load(Ordering::Acquire),
        oem_programs: OEM_PROGRAMS.load(Ordering::Acquire),
        odm_programs: ODM_PROGRAMS.load(Ordering::Acquire),
        certified_platforms: CERTIFIED_PLATFORMS.load(Ordering::Acquire),
    }
}

#[cfg(test)]
pub fn reset_for_tests() {
    PLATFORM_CERT_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static PLATFORM_CERT_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn whql_like_compat_lab_and_oem_qualification_flow() {
        let _guard = PLATFORM_CERT_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_platform_cert_program().expect("init");

        run_hardware_compat_lab(
            HardwareMatrixTarget {
                machine_hash: 0x10,
                firmware_hash: 0x11,
                bios_uefi_version_hash: 0x12,
                gpu_hash: 0x13,
                nic_hash: 0x14,
                storage_hash: 0x15,
                dock_hash: 0x16,
                firmware_type: FirmwareType::Uefi,
            },
            ValidationSuite {
                sleep_resume_cycles: 100,
                hotplug_cycles: 120,
                power_state_transitions: 140,
                include_gpu_stress: true,
                include_nic_stress: true,
                include_storage_stress: true,
            },
            MatrixRunResult {
                passed: true,
                sleep_resume_failures: 0,
                hotplug_failures: 0,
                power_state_failures: 0,
                driver_failures: 0,
            },
        )
        .expect("compat");

        qualify_oem_odm(OemQualificationRecord {
            oem_hash: 0x20,
            odm_hash: 0x30,
            platform_hash: 0x40,
            tier: CertificationTier::OemProduction,
            waiver_hash: 0,
        })
        .expect("qual");

        let s = platform_cert_status();
        assert_eq!(s.matrix_runs, 1);
        assert_eq!(s.matrix_passes, 1);
        assert_eq!(s.certified_platforms, 1);
        assert_eq!(s.oem_programs, 1);
    }

    #[test]
    fn matrix_detects_sleep_hotplug_power_and_driver_regressions() {
        let _guard = PLATFORM_CERT_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_platform_cert_program().expect("init");

        let res = run_hardware_compat_lab(
            HardwareMatrixTarget {
                machine_hash: 1,
                firmware_hash: 2,
                bios_uefi_version_hash: 3,
                gpu_hash: 4,
                nic_hash: 5,
                storage_hash: 6,
                dock_hash: 7,
                firmware_type: FirmwareType::Bios,
            },
            ValidationSuite {
                sleep_resume_cycles: 10,
                hotplug_cycles: 10,
                power_state_transitions: 10,
                include_gpu_stress: true,
                include_nic_stress: false,
                include_storage_stress: false,
            },
            MatrixRunResult {
                passed: false,
                sleep_resume_failures: 2,
                hotplug_failures: 1,
                power_state_failures: 3,
                driver_failures: 1,
            },
        );
        assert!(res.is_err());

        let s = platform_cert_status();
        assert_eq!(s.matrix_runs, 1);
        assert!(s.matrix_failures >= 1);
        assert_eq!(s.sleep_resume_failures, 2);
        assert_eq!(s.hotplug_failures, 1);
        assert_eq!(s.power_state_failures, 3);
        assert_eq!(s.driver_failures, 1);

        assert!(qualify_oem_odm(OemQualificationRecord {
            oem_hash: 0xAA,
            odm_hash: 0xBB,
            platform_hash: 0xCC,
            tier: CertificationTier::OemPreload,
            waiver_hash: 0,
        })
        .is_err());
    }
}
