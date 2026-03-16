use crate::{
    appcompat, arch, drivers, graphics, ipc, memory, network, process, security, security_chain,
    storage, vfs, vm, KernelError, KernelResult,
};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const PAGE_SIZE: usize = 4096;
pub const MAX_CPUS: usize = 256;
pub const MAGIC_HANDOFF: u64 = 0x43524D494D4D4F53; // "CRMIMMOS"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BootStage {
    Reset = 0,
    UefiValidated = 1,
    AcpiParsed = 2,
    InterruptsReady = 3,
    SmpOnline = 4,
    KernelServicesReady = 5,
    Recovery = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BootMode {
    Normal,
    Recovery,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct MemoryRegion {
    pub base: u64,
    pub len: u64,
    pub kind: MemoryRegionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MemoryRegionKind {
    Usable = 1,
    Reserved = 2,
    AcpiReclaim = 3,
    Mmio = 4,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct UefiInfo {
    pub memory_map_addr: u64,
    pub memory_map_len: u32,
    pub memory_map_desc_size: u32,
    pub framebuffer_addr: u64,
    pub framebuffer_size: u64,
    pub secure_boot_enabled: bool,
    pub firmware_vendor_hash: u64,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct AcpiInfo {
    pub rsdp_addr: u64,
    pub xsdt_addr: u64,
    pub madt_addr: u64,
    pub hpet_addr: u64,
    pub rsdp_checksum: u8,
    pub xsdt_checksum: u8,
    pub madt_checksum: u8,
    pub rsdp_revision: u8,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct CpuInfo {
    pub lapic_id: u32,
    pub flags: u32,
}

impl CpuInfo {
    pub const FLAG_BSP: u32 = 1 << 0;
    pub const FLAG_ENABLED: u32 = 1 << 1;
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct BootHandoff {
    pub magic: u64,
    pub mode: BootMode,
    pub kernel_base: u64,
    pub kernel_size: u64,
    pub cpu_count: u32,
    pub cpus_addr: u64,
    pub memory_regions_addr: u64,
    pub memory_regions_len: u32,
    pub uefi: UefiInfo,
    pub acpi: AcpiInfo,
}

#[derive(Debug, Clone, Copy)]
pub struct BootSummary {
    pub stage: BootStage,
    pub online_cpus: usize,
    pub early_failures: usize,
    pub firmware_events: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct FirmwareTelemetry {
    pub validated_handoffs: usize,
    pub acpi_tables_checked: usize,
    pub recovery_entries: usize,
    pub failed_paths: usize,
    pub firmware_events: u64,
}

static BOOT_STAGE: AtomicU32 = AtomicU32::new(BootStage::Reset as u32);
static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static VALIDATED_HANDOFFS: AtomicUsize = AtomicUsize::new(0);
static ACPI_TABLE_CHECKS: AtomicUsize = AtomicUsize::new(0);
static RECOVERY_ENTRIES: AtomicUsize = AtomicUsize::new(0);
static FAILED_PATHS: AtomicUsize = AtomicUsize::new(0);
static FIRMWARE_EVENTS: AtomicU64 = AtomicU64::new(0);

const fn align_is_ok(v: u64, align: u64) -> bool {
    v != 0 && (v & (align - 1)) == 0
}

fn fail<T>() -> KernelResult<T> {
    FAILED_PATHS.fetch_add(1, Ordering::AcqRel);
    Err(KernelError::InvalidState)
}

fn set_stage(stage: BootStage) {
    BOOT_STAGE.store(stage as u32, Ordering::Release);
}

pub fn stage() -> BootStage {
    match BOOT_STAGE.load(Ordering::Acquire) {
        0 => BootStage::Reset,
        1 => BootStage::UefiValidated,
        2 => BootStage::AcpiParsed,
        3 => BootStage::InterruptsReady,
        4 => BootStage::SmpOnline,
        5 => BootStage::KernelServicesReady,
        _ => BootStage::Recovery,
    }
}

pub fn firmware_telemetry() -> FirmwareTelemetry {
    FirmwareTelemetry {
        validated_handoffs: VALIDATED_HANDOFFS.load(Ordering::Acquire),
        acpi_tables_checked: ACPI_TABLE_CHECKS.load(Ordering::Acquire),
        recovery_entries: RECOVERY_ENTRIES.load(Ordering::Acquire),
        failed_paths: FAILED_PATHS.load(Ordering::Acquire),
        firmware_events: FIRMWARE_EVENTS.load(Ordering::Acquire),
    }
}

pub fn enter_recovery_mode() {
    RECOVERY_ENTRIES.fetch_add(1, Ordering::AcqRel);
    set_stage(BootStage::Recovery);
}

pub fn validate_uefi_handoff(h: &BootHandoff) -> KernelResult<()> {
    if h.magic != MAGIC_HANDOFF {
        return fail();
    }

    if h.mode == BootMode::Recovery {
        enter_recovery_mode();
    }

    if !align_is_ok(h.kernel_base, PAGE_SIZE as u64) || h.kernel_size == 0 {
        return fail();
    }

    if h.cpu_count == 0 || h.cpu_count as usize > MAX_CPUS {
        return fail();
    }

    if h.memory_regions_len == 0 || h.memory_regions_addr == 0 {
        return fail();
    }

    if h.uefi.memory_map_addr == 0
        || h.uefi.memory_map_len == 0
        || h.uefi.memory_map_desc_size == 0
        || h.uefi.firmware_vendor_hash == 0
    {
        return fail();
    }

    if !h.uefi.secure_boot_enabled && h.mode == BootMode::Normal {
        return fail();
    }

    if h.acpi.rsdp_addr == 0 || h.acpi.xsdt_addr == 0 || h.acpi.madt_addr == 0 {
        return fail();
    }

    VALIDATED_HANDOFFS.fetch_add(1, Ordering::AcqRel);
    FIRMWARE_EVENTS.fetch_add(1, Ordering::AcqRel);
    set_stage(BootStage::UefiValidated);
    Ok(())
}

fn checksum_is_valid(sum: u8) -> bool {
    sum == 0
}

pub fn parse_acpi_tables(h: &BootHandoff) -> KernelResult<()> {
    if stage() != BootStage::UefiValidated {
        return fail();
    }

    if !align_is_ok(h.acpi.rsdp_addr, 16)
        || !align_is_ok(h.acpi.xsdt_addr, 8)
        || !align_is_ok(h.acpi.madt_addr, 8)
        || h.acpi.rsdp_revision < 2
        || !checksum_is_valid(h.acpi.rsdp_checksum)
        || !checksum_is_valid(h.acpi.xsdt_checksum)
        || !checksum_is_valid(h.acpi.madt_checksum)
    {
        return fail();
    }

    ACPI_TABLE_CHECKS.fetch_add(3, Ordering::AcqRel);
    FIRMWARE_EVENTS.fetch_add(1, Ordering::AcqRel);
    set_stage(BootStage::AcpiParsed);
    Ok(())
}

pub fn init_interrupts(h: &BootHandoff) -> KernelResult<()> {
    if stage() != BootStage::AcpiParsed {
        return fail();
    }

    let gdt = arch::x86_64::GdtLayout::hardened_default();
    let mut idt = arch::x86_64::Idt::empty();
    idt.install_handler(32, h.kernel_base);
    arch::x86_64::init_descriptor_tables(&gdt, &idt)?;

    let apic = arch::x86_64::ApicConfig {
        lapic_base: arch::x86_64::APIC_DEFAULT_BASE,
        ioapic_base: arch::x86_64::IOAPIC_DEFAULT_BASE,
        spurious_vector: 0xFF,
    };
    arch::x86_64::init_interrupt_controller(apic)?;

    FIRMWARE_EVENTS.fetch_add(1, Ordering::AcqRel);
    set_stage(BootStage::InterruptsReady);
    Ok(())
}

pub fn bringup_smp(cpus: &[CpuInfo], expected: usize) -> KernelResult<usize> {
    if stage() != BootStage::InterruptsReady {
        return fail();
    }

    if cpus.is_empty() || cpus.len() != expected || cpus.len() > MAX_CPUS {
        return fail();
    }

    let mut has_bsp = false;
    let mut enabled = 0usize;

    for cpu in cpus {
        if cpu.flags & CpuInfo::FLAG_BSP != 0 {
            has_bsp = true;
        }
        if cpu.flags & CpuInfo::FLAG_ENABLED != 0 {
            enabled += 1;
        }
    }

    if !has_bsp || enabled == 0 {
        return fail();
    }

    arch::x86_64::prepare_trampoline(arch::x86_64::Trampoline {
        physical_base: 0x7000,
        size_bytes: 4096,
        entry_point: 0x8000,
    })?;
    arch::x86_64::finalize_smp(expected, enabled)?;

    ONLINE_CPUS.store(enabled, Ordering::Release);
    FIRMWARE_EVENTS.fetch_add(enabled as u64, Ordering::AcqRel);
    set_stage(BootStage::SmpOnline);
    Ok(enabled)
}

pub fn complete_kernel_boot(
    h: &BootHandoff,
    cpus: &[CpuInfo],
    quantum_ticks: u32,
) -> KernelResult<BootSummary> {
    validate_uefi_handoff(h)?;
    parse_acpi_tables(h)?;
    init_interrupts(h)?;

    let expected = h.cpu_count as usize;
    bringup_smp(cpus, expected)?;

    arch::init_cpu_features();
    memory::init(memory::MemoryLayout::new(h.kernel_size as usize * 64))?;
    security::init_policy()?;
    drivers::init_driver_core()?;
    drivers::enforce_iommu()?;
    vm::init_vm()?;
    ipc::init_ipc()?;
    network::init_network()?;
    storage::init_storage()?;
    graphics::init_graphics(graphics::Framebuffer {
        base: h.uefi.framebuffer_addr,
        width: 1920,
        height: 1080,
        stride: 1920,
        format: graphics::PixelFormat::Bgra8888,
    })?;
    appcompat::init_appcompat()?;
    security_chain::init_security_chain(security_chain::policy_2026_max())?;
    process::init_scheduler(quantum_ticks)?;
    vfs::init_vfs()?;

    set_stage(BootStage::KernelServicesReady);
    let t = firmware_telemetry();
    Ok(BootSummary {
        stage: stage(),
        online_cpus: ONLINE_CPUS.load(Ordering::Acquire),
        early_failures: t.failed_paths,
        firmware_events: t.firmware_events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_handoff() -> BootHandoff {
        BootHandoff {
            magic: MAGIC_HANDOFF,
            mode: BootMode::Normal,
            kernel_base: 0x20_0000,
            kernel_size: 0x10_0000,
            cpu_count: 1,
            cpus_addr: 0,
            memory_regions_addr: 0x8000,
            memory_regions_len: 4,
            uefi: UefiInfo {
                memory_map_addr: 0x10000,
                memory_map_len: 512,
                memory_map_desc_size: 48,
                framebuffer_addr: 0xE000_0000,
                framebuffer_size: 8 * 1024 * 1024,
                secure_boot_enabled: true,
                firmware_vendor_hash: 0xAABBCC,
            },
            acpi: AcpiInfo {
                rsdp_addr: 0x9000,
                xsdt_addr: 0xA000,
                madt_addr: 0xB000,
                hpet_addr: 0xC000,
                rsdp_checksum: 0,
                xsdt_checksum: 0,
                madt_checksum: 0,
                rsdp_revision: 2,
            },
        }
    }

    #[test]
    fn uefi_validation_rejects_bad_magic() {
        let mut h = fake_handoff();
        h.magic = 0;
        assert!(validate_uefi_handoff(&h).is_err());
    }

    #[test]
    fn boot_stage_progresses() {
        let h = fake_handoff();
        validate_uefi_handoff(&h).expect("uefi");
        parse_acpi_tables(&h).expect("acpi");
        init_interrupts(&h).expect("int");

        let cpus = [CpuInfo {
            lapic_id: 0,
            flags: CpuInfo::FLAG_BSP | CpuInfo::FLAG_ENABLED,
        }];

        let online = bringup_smp(&cpus, 1).expect("smp");
        assert_eq!(online, 1);
        assert_eq!(stage(), BootStage::SmpOnline);
    }

    #[test]
    fn acpi_checksum_is_enforced() {
        let mut h = fake_handoff();
        h.acpi.madt_checksum = 1;
        validate_uefi_handoff(&h).expect("uefi");
        assert!(parse_acpi_tables(&h).is_err());
    }

    #[test]
    fn smp_mismatch_is_rejected() {
        let h = fake_handoff();
        validate_uefi_handoff(&h).expect("uefi");
        parse_acpi_tables(&h).expect("acpi");
        init_interrupts(&h).expect("int");

        let cpus = [CpuInfo {
            lapic_id: 0,
            flags: CpuInfo::FLAG_BSP | CpuInfo::FLAG_ENABLED,
        }];

        assert!(bringup_smp(&cpus, 2).is_err());
    }
}
