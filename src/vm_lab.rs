use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const MAX_VM_PROFILES: usize = 256;
pub const MAX_SMOKE_RUNS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FirmwareMode {
    Bios,
    Uefi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Hypervisor {
    VirtualBox,
    Qemu,
}

#[derive(Debug, Clone, Copy)]
pub struct VmProfile {
    pub name_hash: u64,
    pub hypervisor: Hypervisor,
    pub firmware: FirmwareMode,
    pub cpus: u8,
    pub ram_mib: u32,
    pub disk_gib: u32,
    pub serial_enabled: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct BootArtifact {
    pub kernel_hash: u64,
    pub bootloader_hash: u64,
    pub iso_hash: u64,
    pub signed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct VmSmokeResult {
    pub boot_ok: bool,
    pub login_prompt_ok: bool,
    pub panic_free: bool,
    pub serial_log_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct VmLabStatus {
    pub profiles: usize,
    pub artifacts_validated: usize,
    pub smoke_runs: usize,
    pub smoke_failures: usize,
    pub uefi_profiles: usize,
    pub bios_profiles: usize,
    pub virtualbox_profiles: usize,
    pub qemu_profiles: usize,
}

static VM_LAB_READY: AtomicBool = AtomicBool::new(false);
static VM_PROFILES: AtomicUsize = AtomicUsize::new(0);
static ARTIFACTS_VALIDATED: AtomicUsize = AtomicUsize::new(0);
static SMOKE_RUNS: AtomicUsize = AtomicUsize::new(0);
static SMOKE_FAILURES: AtomicUsize = AtomicUsize::new(0);
static UEFI_PROFILES: AtomicUsize = AtomicUsize::new(0);
static BIOS_PROFILES: AtomicUsize = AtomicUsize::new(0);
static VBOX_PROFILES: AtomicUsize = AtomicUsize::new(0);
static QEMU_PROFILES: AtomicUsize = AtomicUsize::new(0);

pub fn init_vm_lab() -> KernelResult<()> {
    if VM_LAB_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    VM_PROFILES.store(0, Ordering::Release);
    ARTIFACTS_VALIDATED.store(0, Ordering::Release);
    SMOKE_RUNS.store(0, Ordering::Release);
    SMOKE_FAILURES.store(0, Ordering::Release);
    UEFI_PROFILES.store(0, Ordering::Release);
    BIOS_PROFILES.store(0, Ordering::Release);
    VBOX_PROFILES.store(0, Ordering::Release);
    QEMU_PROFILES.store(0, Ordering::Release);
    Ok(())
}

pub fn register_vm_profile(profile: VmProfile) -> KernelResult<()> {
    if !VM_LAB_READY.load(Ordering::Acquire)
        || profile.name_hash == 0
        || profile.cpus == 0
        || profile.ram_mib < 256
        || profile.disk_gib < 4
        || !profile.serial_enabled
        || VM_PROFILES.load(Ordering::Acquire) >= MAX_VM_PROFILES
    {
        return Err(KernelError::InvalidState);
    }

    VM_PROFILES.fetch_add(1, Ordering::AcqRel);
    match profile.firmware {
        FirmwareMode::Uefi => {
            UEFI_PROFILES.fetch_add(1, Ordering::AcqRel);
        }
        FirmwareMode::Bios => {
            BIOS_PROFILES.fetch_add(1, Ordering::AcqRel);
        }
    }

    match profile.hypervisor {
        Hypervisor::VirtualBox => {
            VBOX_PROFILES.fetch_add(1, Ordering::AcqRel);
        }
        Hypervisor::Qemu => {
            QEMU_PROFILES.fetch_add(1, Ordering::AcqRel);
        }
    }

    Ok(())
}

pub fn validate_boot_artifact(artifact: BootArtifact) -> KernelResult<()> {
    if !VM_LAB_READY.load(Ordering::Acquire)
        || artifact.kernel_hash == 0
        || artifact.bootloader_hash == 0
        || artifact.iso_hash == 0
        || !artifact.signed
    {
        return Err(KernelError::InvalidState);
    }

    ARTIFACTS_VALIDATED.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn record_smoke_run(result: VmSmokeResult) -> KernelResult<()> {
    if !VM_LAB_READY.load(Ordering::Acquire)
        || result.serial_log_hash == 0
        || SMOKE_RUNS.load(Ordering::Acquire) >= MAX_SMOKE_RUNS
    {
        return Err(KernelError::InvalidState);
    }

    SMOKE_RUNS.fetch_add(1, Ordering::AcqRel);
    if !(result.boot_ok && result.login_prompt_ok && result.panic_free) {
        SMOKE_FAILURES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    Ok(())
}

pub fn vm_lab_status() -> VmLabStatus {
    VmLabStatus {
        profiles: VM_PROFILES.load(Ordering::Acquire),
        artifacts_validated: ARTIFACTS_VALIDATED.load(Ordering::Acquire),
        smoke_runs: SMOKE_RUNS.load(Ordering::Acquire),
        smoke_failures: SMOKE_FAILURES.load(Ordering::Acquire),
        uefi_profiles: UEFI_PROFILES.load(Ordering::Acquire),
        bios_profiles: BIOS_PROFILES.load(Ordering::Acquire),
        virtualbox_profiles: VBOX_PROFILES.load(Ordering::Acquire),
        qemu_profiles: QEMU_PROFILES.load(Ordering::Acquire),
    }
}

#[cfg(test)]
pub fn reset_for_tests() {
    VM_LAB_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static VM_LAB_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn virtualbox_and_qemu_smoke_flow() {
        let _guard = VM_LAB_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_vm_lab().expect("init");

        register_vm_profile(VmProfile {
            name_hash: 1,
            hypervisor: Hypervisor::VirtualBox,
            firmware: FirmwareMode::Uefi,
            cpus: 2,
            ram_mib: 1024,
            disk_gib: 16,
            serial_enabled: true,
        })
        .expect("vbox");

        register_vm_profile(VmProfile {
            name_hash: 2,
            hypervisor: Hypervisor::Qemu,
            firmware: FirmwareMode::Bios,
            cpus: 2,
            ram_mib: 1024,
            disk_gib: 16,
            serial_enabled: true,
        })
        .expect("qemu");

        validate_boot_artifact(BootArtifact {
            kernel_hash: 3,
            bootloader_hash: 4,
            iso_hash: 5,
            signed: true,
        })
        .expect("artifact");

        record_smoke_run(VmSmokeResult {
            boot_ok: true,
            login_prompt_ok: true,
            panic_free: true,
            serial_log_hash: 6,
        })
        .expect("smoke");

        let st = vm_lab_status();
        assert_eq!(st.profiles, 2);
        assert_eq!(st.artifacts_validated, 1);
        assert_eq!(st.smoke_runs, 1);
        assert_eq!(st.smoke_failures, 0);
        assert_eq!(st.uefi_profiles, 1);
        assert_eq!(st.bios_profiles, 1);
        assert_eq!(st.virtualbox_profiles, 1);
        assert_eq!(st.qemu_profiles, 1);
    }
}
