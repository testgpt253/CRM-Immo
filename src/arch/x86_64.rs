use crate::{KernelError, KernelResult};
use core::mem;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub const IDT_ENTRIES: usize = 256;
pub const APIC_DEFAULT_BASE: u64 = 0xFEE0_0000;
pub const IOAPIC_DEFAULT_BASE: u64 = 0xFEC0_0000;
pub const TRAMPOLINE_ALIGNMENT: u64 = 4096;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const CR4_UMIP: u64 = 1 << 11;

#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct DescriptorTablePointer {
    pub limit: u16,
    pub base: u64,
}

#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct GdtLayout {
    pub null: u64,
    pub kernel_code: u64,
    pub kernel_data: u64,
    pub user_code: u64,
    pub user_data: u64,
    pub tss_low: u64,
    pub tss_high: u64,
}

impl GdtLayout {
    pub const fn hardened_default() -> Self {
        Self {
            null: 0,
            kernel_code: 0x00AF9A000000FFFF,
            kernel_data: 0x00AF92000000FFFF,
            user_code: 0x00AFFA000000FFFF,
            user_data: 0x00AFF2000000FFFF,
            tss_low: 0,
            tss_high: 0,
        }
    }

    pub fn pointer(&self) -> DescriptorTablePointer {
        DescriptorTablePointer {
            limit: (mem::size_of::<Self>() - 1) as u16,
            base: self as *const Self as u64,
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct IdtEntry {
    pub offset_low: u16,
    pub selector: u16,
    pub ist: u8,
    pub attrs: u8,
    pub offset_mid: u16,
    pub offset_high: u32,
    pub zero: u32,
}

impl IdtEntry {
    pub const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            attrs: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    pub const fn interrupt(handler: u64, dpl: u8, ist: u8) -> Self {
        Self {
            offset_low: (handler & 0xFFFF) as u16,
            selector: 0x08,
            ist: ist & 0x7,
            attrs: 0x8E | ((dpl & 0x3) << 5),
            offset_mid: ((handler >> 16) & 0xFFFF) as u16,
            offset_high: ((handler >> 32) & 0xFFFF_FFFF) as u32,
            zero: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Idt {
    pub entries: [IdtEntry; IDT_ENTRIES],
}

impl Idt {
    pub const fn empty() -> Self {
        Self {
            entries: [IdtEntry::missing(); IDT_ENTRIES],
        }
    }

    pub fn install_handler(&mut self, vector: u8, handler: u64) {
        self.entries[vector as usize] = IdtEntry::interrupt(handler, 0, 0);
    }

    pub fn pointer(&self) -> DescriptorTablePointer {
        DescriptorTablePointer {
            limit: (mem::size_of::<Self>() - 1) as u16,
            base: self as *const Self as u64,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ApicConfig {
    pub lapic_base: u64,
    pub ioapic_base: u64,
    pub spurious_vector: u8,
}

impl ApicConfig {
    pub const fn hardened_default() -> Self {
        Self {
            lapic_base: APIC_DEFAULT_BASE,
            ioapic_base: IOAPIC_DEFAULT_BASE,
            spurious_vector: 0xFF,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Trampoline {
    pub physical_base: u64,
    pub size_bytes: u32,
    pub entry_point: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SmpTopology {
    pub declared_cpus: usize,
    pub online_cpus: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct EarlyTelemetry {
    pub gdt_idt_loads: usize,
    pub apic_inits: usize,
    pub sipi_count: usize,
    pub hardening_writes: usize,
}

static ARCH_INTERRUPTS_READY: AtomicBool = AtomicBool::new(false);
static ARCH_SMP_READY: AtomicBool = AtomicBool::new(false);
static HW_OPS_ENABLED: AtomicBool = AtomicBool::new(false);
static LAPIC_BASE: AtomicU64 = AtomicU64::new(APIC_DEFAULT_BASE);
static IOAPIC_BASE: AtomicU64 = AtomicU64::new(IOAPIC_DEFAULT_BASE);
static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static GDT_IDT_LOADS: AtomicUsize = AtomicUsize::new(0);
static APIC_INITS: AtomicUsize = AtomicUsize::new(0);
static SIPI_COUNT: AtomicUsize = AtomicUsize::new(0);
static HARDENING_WRITES: AtomicUsize = AtomicUsize::new(0);

pub fn enable_hardware_ops() {
    HW_OPS_ENABLED.store(true, Ordering::Release);
}

fn load_descriptor_tables(ptr_gdt: &DescriptorTablePointer, ptr_idt: &DescriptorTablePointer) {
    if !HW_OPS_ENABLED.load(Ordering::Acquire) {
        return;
    }

    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("lgdt [{0}]", in(reg) ptr_gdt, options(nostack, preserves_flags, readonly));
        core::arch::asm!("lidt [{0}]", in(reg) ptr_idt, options(nostack, preserves_flags, readonly));
    }
}

fn apply_cr4_hardening() {
    if !HW_OPS_ENABLED.load(Ordering::Acquire) {
        return;
    }

    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nostack, preserves_flags));
        cr4 |= CR4_SMEP | CR4_SMAP | CR4_UMIP;
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
}

fn lapic_write(base: u64, reg: u32, value: u32) {
    if !HW_OPS_ENABLED.load(Ordering::Acquire) {
        return;
    }
    unsafe {
        let p = (base + reg as u64) as *mut u32;
        ptr::write_volatile(p, value);
    }
}

fn send_startup_ipi(apic_id: u32, vector: u8) {
    if !HW_OPS_ENABLED.load(Ordering::Acquire) {
        return;
    }

    let lapic = LAPIC_BASE.load(Ordering::Acquire);
    let icr_hi = 0x310;
    let icr_lo = 0x300;

    lapic_write(lapic, icr_hi, apic_id << 24);
    lapic_write(lapic, icr_lo, 0x0000_0600 | vector as u32);
    SIPI_COUNT.fetch_add(1, Ordering::AcqRel);
}

pub fn init_descriptor_tables(gdt: &GdtLayout, idt: &Idt) -> KernelResult<()> {
    let gdt_ptr = gdt.pointer();
    let idt_ptr = idt.pointer();

    if gdt_ptr.base == 0 || idt_ptr.base == 0 || gdt_ptr.limit == 0 || idt_ptr.limit == 0 {
        return Err(KernelError::InvalidState);
    }

    load_descriptor_tables(&gdt_ptr, &idt_ptr);
    apply_cr4_hardening();
    GDT_IDT_LOADS.fetch_add(1, Ordering::AcqRel);
    HARDENING_WRITES.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn init_interrupt_controller(cfg: ApicConfig) -> KernelResult<()> {
    if cfg.lapic_base == 0 || cfg.ioapic_base == 0 || cfg.spurious_vector < 0x20 {
        return Err(KernelError::InvalidState);
    }

    LAPIC_BASE.store(cfg.lapic_base, Ordering::Release);
    IOAPIC_BASE.store(cfg.ioapic_base, Ordering::Release);
    lapic_write(cfg.lapic_base, 0xF0, 0x100 | cfg.spurious_vector as u32);
    ARCH_INTERRUPTS_READY.store(true, Ordering::Release);
    APIC_INITS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn prepare_trampoline(tramp: Trampoline) -> KernelResult<()> {
    if tramp.physical_base == 0
        || (tramp.physical_base & (TRAMPOLINE_ALIGNMENT - 1)) != 0
        || tramp.size_bytes < 4096
        || tramp.entry_point == 0
    {
        return Err(KernelError::InvalidState);
    }
    Ok(())
}

pub fn finalize_smp(declared_cpus: usize, online_cpus: usize) -> KernelResult<SmpTopology> {
    if !ARCH_INTERRUPTS_READY.load(Ordering::Acquire)
        || declared_cpus == 0
        || online_cpus == 0
        || online_cpus > declared_cpus
    {
        return Err(KernelError::InvalidState);
    }

    if online_cpus > 1 {
        for apic_id in 1..online_cpus as u32 {
            send_startup_ipi(apic_id, 0x08);
        }
    }

    ONLINE_CPUS.store(online_cpus, Ordering::Release);
    ARCH_SMP_READY.store(true, Ordering::Release);
    Ok(SmpTopology {
        declared_cpus,
        online_cpus,
    })
}

pub fn interrupts_ready() -> bool {
    ARCH_INTERRUPTS_READY.load(Ordering::Acquire)
}

pub fn smp_ready() -> bool {
    ARCH_SMP_READY.load(Ordering::Acquire)
}

pub fn online_cpus() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

pub fn early_telemetry() -> EarlyTelemetry {
    EarlyTelemetry {
        gdt_idt_loads: GDT_IDT_LOADS.load(Ordering::Acquire),
        apic_inits: APIC_INITS.load(Ordering::Acquire),
        sipi_count: SIPI_COUNT.load(Ordering::Acquire),
        hardening_writes: HARDENING_WRITES.load(Ordering::Acquire),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_idt_and_gdt_contract_is_valid() {
        let gdt = GdtLayout::hardened_default();
        let mut idt = Idt::empty();
        idt.install_handler(32, 0xFFFF8000_00001000);
        assert!(init_descriptor_tables(&gdt, &idt).is_ok());
        let t = early_telemetry();
        assert!(t.gdt_idt_loads >= 1);
    }

    #[test]
    fn trampoline_alignment_is_enforced() {
        let bad = Trampoline {
            physical_base: 0x1003,
            size_bytes: 4096,
            entry_point: 0x2000,
        };
        assert!(prepare_trampoline(bad).is_err());
    }
}
