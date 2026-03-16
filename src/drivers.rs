use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_DEVICES: usize = 4096;
pub const MAX_DRIVERS: usize = 256;
pub const MAX_DMA_MAPPINGS: usize = 16384;
pub const MAX_IRQ_THREADS: usize = 1024;
pub const MAX_RELIABILITY_EVENTS: usize = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeviceClass {
    Unclassified = 0x00,
    MassStorage = 0x01,
    Network = 0x02,
    Display = 0x03,
    Multimedia = 0x04,
    Memory = 0x05,
    Bridge = 0x06,
    SerialBus = 0x0C,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DriverKind {
    Storage,
    Network,
    Graphics,
    Input,
    Audio,
    Usb,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DriverState {
    Loaded = 0,
    Probed = 1,
    Active = 2,
    Suspended = 3,
    Hibernated = 4,
    Faulted = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HardwareDriver {
    Nvme,
    Ahci,
    Xhci,
    Gpu,
    Nic,
    Audio,
    Input,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DmaDirection {
    ToDevice,
    FromDevice,
    Bidirectional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PowerState {
    D0,
    D1,
    D2,
    D3Hot,
    D3Cold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqMode {
    Msi { vector_start: u8, vector_count: u8 },
    Msix { table_size: u16, vector_start: u8 },
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceId {
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: DeviceClass,
    pub subclass: u8,
    pub prog_if: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct PciAddress {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciAddress {
    pub const fn is_valid(&self) -> bool {
        self.device < 32 && self.function < 8
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Bar {
    pub index: u8,
    pub base: u64,
    pub size: u64,
    pub is_mmio: bool,
    pub prefetchable: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct InterruptConfig {
    pub msi_supported: bool,
    pub msix_supported: bool,
    pub vector_start: u8,
    pub vector_count: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct DmaConstraints {
    pub requires_iommu: bool,
    pub max_address_bits: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceDescriptor {
    pub id: DeviceId,
    pub pci: PciAddress,
    pub bars: [Option<Bar>; 6],
    pub interrupt: InterruptConfig,
    pub dma: DmaConstraints,
}

#[derive(Debug, Clone, Copy)]
pub struct DriverDescriptor {
    pub name: &'static str,
    pub kind: DriverKind,
    pub supports_class: DeviceClass,
    pub requires_dma: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DriverBinding {
    pub driver_index: usize,
    pub device_index: usize,
    pub state: DriverState,
}

#[derive(Debug, Clone, Copy)]
pub struct DmaMapEntry {
    pub iova: u64,
    pub phys: u64,
    pub bytes: u32,
    pub device_index: usize,
    pub direction: DmaDirection,
}

#[derive(Debug, Clone, Copy)]
pub struct IrqThread {
    pub irq_vector: u16,
    pub cpu_affinity: u16,
    pub priority: u8,
    pub threaded: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ReliabilityEvent {
    pub device_index: usize,
    pub restart_count: u16,
    pub fault_code: u16,
}

static DRIVER_CORE_READY: AtomicBool = AtomicBool::new(false);
static DEVICE_COUNT: AtomicUsize = AtomicUsize::new(0);
static DRIVER_COUNT: AtomicUsize = AtomicUsize::new(0);
static BINDING_COUNT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_IRQ_VECTORS: AtomicU32 = AtomicU32::new(0);
static IOMMU_ENFORCED: AtomicBool = AtomicBool::new(false);

static DMA_MAP_COUNT: AtomicUsize = AtomicUsize::new(0);
static IOMMU_INVALIDATIONS: AtomicU64 = AtomicU64::new(0);
static IRQ_THREAD_COUNT: AtomicUsize = AtomicUsize::new(0);
static IRQ_AFFINITY_UPDATES: AtomicU64 = AtomicU64::new(0);
static SUSPEND_EVENTS: AtomicU64 = AtomicU64::new(0);
static RESUME_EVENTS: AtomicU64 = AtomicU64::new(0);
static HIBERNATE_EVENTS: AtomicU64 = AtomicU64::new(0);
static DRIVER_CRASHES: AtomicU64 = AtomicU64::new(0);
static DRIVER_RESTARTS: AtomicU64 = AtomicU64::new(0);
static RELIABILITY_EVENTS: AtomicUsize = AtomicUsize::new(0);

static mut DEVICE_POWER: [PowerState; MAX_DEVICES] = [PowerState::D0; MAX_DEVICES];
static mut DRIVER_RESTART_COUNT: [u16; MAX_DEVICES] = [0; MAX_DEVICES];

pub fn init_driver_core() -> KernelResult<()> {
    if DRIVER_CORE_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }
    DEVICE_COUNT.store(0, Ordering::Release);
    DRIVER_COUNT.store(0, Ordering::Release);
    BINDING_COUNT.store(0, Ordering::Release);
    ACTIVE_IRQ_VECTORS.store(0, Ordering::Release);
    IOMMU_ENFORCED.store(false, Ordering::Release);

    DMA_MAP_COUNT.store(0, Ordering::Release);
    IOMMU_INVALIDATIONS.store(0, Ordering::Release);
    IRQ_THREAD_COUNT.store(0, Ordering::Release);
    IRQ_AFFINITY_UPDATES.store(0, Ordering::Release);
    SUSPEND_EVENTS.store(0, Ordering::Release);
    RESUME_EVENTS.store(0, Ordering::Release);
    HIBERNATE_EVENTS.store(0, Ordering::Release);
    DRIVER_CRASHES.store(0, Ordering::Release);
    DRIVER_RESTARTS.store(0, Ordering::Release);
    RELIABILITY_EVENTS.store(0, Ordering::Release);

    unsafe {
        let mut i = 0;
        while i < MAX_DEVICES {
            DEVICE_POWER[i] = PowerState::D0;
            DRIVER_RESTART_COUNT[i] = 0;
            i += 1;
        }
    }

    Ok(())
}

pub fn enforce_iommu() -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }
    IOMMU_ENFORCED.store(true, Ordering::Release);
    Ok(())
}

pub fn register_device(dev: &DeviceDescriptor) -> KernelResult<usize> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || !dev.pci.is_valid() {
        return Err(KernelError::InvalidState);
    }

    let index = DEVICE_COUNT.fetch_add(1, Ordering::AcqRel);
    if index >= MAX_DEVICES {
        DEVICE_COUNT.fetch_sub(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    if dev.dma.requires_iommu && !IOMMU_ENFORCED.load(Ordering::Acquire) {
        DEVICE_COUNT.fetch_sub(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    unsafe {
        DEVICE_POWER[index] = PowerState::D0;
    }

    Ok(index)
}

pub fn register_driver(driver: DriverDescriptor) -> KernelResult<usize> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || driver.name.is_empty() {
        return Err(KernelError::InvalidState);
    }

    let index = DRIVER_COUNT.fetch_add(1, Ordering::AcqRel);
    if index >= MAX_DRIVERS {
        DRIVER_COUNT.fetch_sub(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    Ok(index)
}

pub fn bind_driver(driver: DriverDescriptor, dev: &DeviceDescriptor) -> KernelResult<DriverBinding> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || driver.supports_class != dev.id.class {
        return Err(KernelError::InvalidState);
    }

    if driver.requires_dma && dev.dma.requires_iommu && !IOMMU_ENFORCED.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    let driver_index = register_driver(driver)?;
    let device_index = register_device(dev)?;
    BINDING_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(DriverBinding {
        driver_index,
        device_index,
        state: DriverState::Probed,
    })
}

pub fn configure_interrupts(int_cfg: InterruptConfig) -> KernelResult<u8> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire)
        || int_cfg.vector_count == 0
        || int_cfg.vector_start < 0x20
        || (!int_cfg.msi_supported && !int_cfg.msix_supported)
    {
        return Err(KernelError::InvalidState);
    }

    ACTIVE_IRQ_VECTORS.fetch_add(int_cfg.vector_count as u32, Ordering::AcqRel);
    Ok(int_cfg.vector_start)
}

pub fn configure_msi_mode(device_index: usize, mode: IrqMode) -> KernelResult<u16> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || device_index >= DEVICE_COUNT.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    let vectors = match mode {
        IrqMode::Msi { vector_start, vector_count } => {
            if vector_start < 0x20 || vector_count == 0 {
                return Err(KernelError::InvalidState);
            }
            vector_count as u32
        }
        IrqMode::Msix { table_size, vector_start } => {
            if vector_start < 0x20 || table_size == 0 {
                return Err(KernelError::InvalidState);
            }
            table_size as u32
        }
    };

    ACTIVE_IRQ_VECTORS.fetch_add(vectors, Ordering::AcqRel);
    Ok(vectors as u16)
}

pub fn register_irq_thread(thread: IrqThread) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire)
        || thread.irq_vector < 0x20
        || thread.priority == 0
        || IRQ_THREAD_COUNT.load(Ordering::Acquire) >= MAX_IRQ_THREADS
    {
        return Err(KernelError::InvalidState);
    }

    IRQ_THREAD_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn set_irq_affinity(_irq_vector: u16, cpu_affinity: u16) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || cpu_affinity == 0 {
        return Err(KernelError::InvalidState);
    }

    IRQ_AFFINITY_UPDATES.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn dma_map(device_index: usize, phys: u64, bytes: u32, direction: DmaDirection) -> KernelResult<DmaMapEntry> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire)
        || !IOMMU_ENFORCED.load(Ordering::Acquire)
        || device_index >= DEVICE_COUNT.load(Ordering::Acquire)
        || phys == 0
        || bytes == 0
        || DMA_MAP_COUNT.load(Ordering::Acquire) >= MAX_DMA_MAPPINGS
    {
        return Err(KernelError::InvalidState);
    }

    let mapping_id = DMA_MAP_COUNT.fetch_add(1, Ordering::AcqRel) as u64 + 1;
    let iova = ((device_index as u64 + 1) << 40) | (mapping_id << 12);
    Ok(DmaMapEntry {
        iova,
        phys,
        bytes,
        device_index,
        direction,
    })
}

pub fn dma_unmap(entry: DmaMapEntry) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire)
        || entry.iova == 0
        || entry.device_index >= DEVICE_COUNT.load(Ordering::Acquire)
    {
        return Err(KernelError::InvalidState);
    }

    DMA_MAP_COUNT.fetch_sub(1, Ordering::AcqRel);
    IOMMU_INVALIDATIONS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn transition_state(binding: &mut DriverBinding, target: DriverState) -> KernelResult<()> {
    let valid = matches!(
        (binding.state, target),
        (DriverState::Loaded, DriverState::Probed)
            | (DriverState::Probed, DriverState::Active)
            | (DriverState::Active, DriverState::Suspended)
            | (DriverState::Suspended, DriverState::Active)
            | (DriverState::Suspended, DriverState::Hibernated)
            | (DriverState::Hibernated, DriverState::Active)
            | (_, DriverState::Faulted)
    );

    if !valid {
        return Err(KernelError::InvalidState);
    }

    binding.state = target;
    Ok(())
}

pub fn suspend_device(device_index: usize) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || device_index >= DEVICE_COUNT.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    unsafe {
        DEVICE_POWER[device_index] = PowerState::D3Hot;
    }
    SUSPEND_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn resume_device(device_index: usize) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || device_index >= DEVICE_COUNT.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    unsafe {
        DEVICE_POWER[device_index] = PowerState::D0;
    }
    RESUME_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn hibernate_device(device_index: usize) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || device_index >= DEVICE_COUNT.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    unsafe {
        DEVICE_POWER[device_index] = PowerState::D3Cold;
    }
    HIBERNATE_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn report_driver_crash(device_index: usize, fault_code: u16) -> KernelResult<ReliabilityEvent> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire)
        || device_index >= DEVICE_COUNT.load(Ordering::Acquire)
        || fault_code == 0
        || RELIABILITY_EVENTS.load(Ordering::Acquire) >= MAX_RELIABILITY_EVENTS
    {
        return Err(KernelError::InvalidState);
    }

    unsafe {
        DRIVER_RESTART_COUNT[device_index] = DRIVER_RESTART_COUNT[device_index].saturating_add(1);
    }

    DRIVER_CRASHES.fetch_add(1, Ordering::AcqRel);
    RELIABILITY_EVENTS.fetch_add(1, Ordering::AcqRel);

    let restart_count = unsafe { DRIVER_RESTART_COUNT[device_index] };
    Ok(ReliabilityEvent {
        device_index,
        restart_count,
        fault_code,
    })
}

pub fn restart_driver(binding: &mut DriverBinding) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) || binding.device_index >= DEVICE_COUNT.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    binding.state = DriverState::Active;
    DRIVER_RESTARTS.fetch_add(1, Ordering::AcqRel);
    resume_device(binding.device_index)
}

pub fn init_hardware_driver(profile: HardwareDriver) -> KernelResult<()> {
    if !DRIVER_CORE_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    let kind = match profile {
        HardwareDriver::Nvme | HardwareDriver::Ahci => DriverKind::Storage,
        HardwareDriver::Xhci | HardwareDriver::Input => DriverKind::Input,
        HardwareDriver::Gpu => DriverKind::Graphics,
        HardwareDriver::Nic => DriverKind::Network,
        HardwareDriver::Audio => DriverKind::Audio,
    };

    let class = match kind {
        DriverKind::Storage => DeviceClass::MassStorage,
        DriverKind::Network => DeviceClass::Network,
        DriverKind::Graphics => DeviceClass::Display,
        DriverKind::Input | DriverKind::Usb => DeviceClass::SerialBus,
        DriverKind::Audio => DeviceClass::Multimedia,
        DriverKind::System => DeviceClass::Bridge,
    };

    let name = match profile {
        HardwareDriver::Nvme => "nvme",
        HardwareDriver::Ahci => "ahci",
        HardwareDriver::Xhci => "xhci",
        HardwareDriver::Gpu => "gpu",
        HardwareDriver::Nic => "nic",
        HardwareDriver::Audio => "audio",
        HardwareDriver::Input => "input",
    };

    let _ = register_driver(DriverDescriptor {
        name,
        kind,
        supports_class: class,
        requires_dma: true,
    })?;
    Ok(())
}

#[cfg(test)]
pub fn reset_for_tests() {
    DRIVER_CORE_READY.store(false, Ordering::Release);
    DEVICE_COUNT.store(0, Ordering::Release);
    DRIVER_COUNT.store(0, Ordering::Release);
    BINDING_COUNT.store(0, Ordering::Release);
    ACTIVE_IRQ_VECTORS.store(0, Ordering::Release);
    IOMMU_ENFORCED.store(false, Ordering::Release);
    DMA_MAP_COUNT.store(0, Ordering::Release);
    IOMMU_INVALIDATIONS.store(0, Ordering::Release);
    IRQ_THREAD_COUNT.store(0, Ordering::Release);
    IRQ_AFFINITY_UPDATES.store(0, Ordering::Release);
    SUSPEND_EVENTS.store(0, Ordering::Release);
    RESUME_EVENTS.store(0, Ordering::Release);
    HIBERNATE_EVENTS.store(0, Ordering::Release);
    DRIVER_CRASHES.store(0, Ordering::Release);
    DRIVER_RESTARTS.store(0, Ordering::Release);
    RELIABILITY_EVENTS.store(0, Ordering::Release);

    unsafe {
        let mut i = 0;
        while i < MAX_DEVICES {
            DEVICE_POWER[i] = PowerState::D0;
            DRIVER_RESTART_COUNT[i] = 0;
            i += 1;
        }
    }
}

pub fn stats() -> (usize, usize, usize, u32, bool) {
    (
        DEVICE_COUNT.load(Ordering::Acquire),
        DRIVER_COUNT.load(Ordering::Acquire),
        BINDING_COUNT.load(Ordering::Acquire),
        ACTIVE_IRQ_VECTORS.load(Ordering::Acquire),
        IOMMU_ENFORCED.load(Ordering::Acquire),
    )
}

pub fn production_stats() -> (usize, u64, usize, u64, u64, u64, u64, u64, usize) {
    (
        DMA_MAP_COUNT.load(Ordering::Acquire),
        IOMMU_INVALIDATIONS.load(Ordering::Acquire),
        IRQ_THREAD_COUNT.load(Ordering::Acquire),
        IRQ_AFFINITY_UPDATES.load(Ordering::Acquire),
        SUSPEND_EVENTS.load(Ordering::Acquire),
        RESUME_EVENTS.load(Ordering::Acquire),
        HIBERNATE_EVENTS.load(Ordering::Acquire),
        DRIVER_CRASHES.load(Ordering::Acquire),
        RELIABILITY_EVENTS.load(Ordering::Acquire),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    fn test_guard() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().expect("lock")
    }

    fn nic() -> DeviceDescriptor {
        DeviceDescriptor {
            id: DeviceId {
                vendor_id: 0x8086,
                device_id: 0x100E,
                class: DeviceClass::Network,
                subclass: 0,
                prog_if: 0,
            },
            pci: PciAddress {
                segment: 0,
                bus: 0,
                device: 2,
                function: 0,
            },
            bars: [None, None, None, None, None, None],
            interrupt: InterruptConfig {
                msi_supported: true,
                msix_supported: true,
                vector_start: 0x40,
                vector_count: 4,
            },
            dma: DmaConstraints {
                requires_iommu: true,
                max_address_bits: 48,
            },
        }
    }

    fn nvme() -> DeviceDescriptor {
        DeviceDescriptor {
            id: DeviceId {
                vendor_id: 0x8086,
                device_id: 0xF1A5,
                class: DeviceClass::MassStorage,
                subclass: 0x08,
                prog_if: 0x02,
            },
            pci: PciAddress {
                segment: 0,
                bus: 0,
                device: 3,
                function: 0,
            },
            bars: [None, None, None, None, None, None],
            interrupt: InterruptConfig {
                msi_supported: true,
                msix_supported: true,
                vector_start: 0x50,
                vector_count: 8,
            },
            dma: DmaConstraints {
                requires_iommu: true,
                max_address_bits: 48,
            },
        }
    }

    #[test]
    fn iommu_required_device_fails_without_enforcement() {
        let _guard = test_guard();
        reset_for_tests();
        init_driver_core().expect("init");
        let dev = nic();
        assert!(register_device(&dev).is_err());
    }

    #[test]
    fn can_bind_and_transition_driver_lifecycle() {
        let _guard = test_guard();
        reset_for_tests();
        init_driver_core().expect("init");
        enforce_iommu().expect("iommu");

        let dev = nic();
        let drv = DriverDescriptor {
            name: "e1000e",
            kind: DriverKind::Network,
            supports_class: DeviceClass::Network,
            requires_dma: true,
        };

        let mut b = bind_driver(drv, &dev).expect("bind");
        b.state = DriverState::Loaded;
        transition_state(&mut b, DriverState::Probed).expect("probed");
        transition_state(&mut b, DriverState::Active).expect("active");
        assert_eq!(b.state, DriverState::Active);

        let vector = configure_interrupts(dev.interrupt).expect("irq");
        assert_eq!(vector, 0x40);
    }

    #[test]
    fn dma_irq_power_and_crash_recovery_flow() {
        let _guard = test_guard();
        reset_for_tests();
        init_driver_core().expect("init");
        enforce_iommu().expect("iommu");

        init_hardware_driver(HardwareDriver::Nvme).expect("hw");
        let dev = nvme();
        let idx = register_device(&dev).expect("dev");

        let map = dma_map(idx, 0x2000_0000, 8192, DmaDirection::Bidirectional).expect("map");
        dma_unmap(map).expect("unmap");

        let vectors = configure_msi_mode(
            idx,
            IrqMode::Msix {
                table_size: 16,
                vector_start: 0x60,
            },
        )
        .expect("msix");
        assert_eq!(vectors, 16);

        register_irq_thread(IrqThread {
            irq_vector: 0x60,
            cpu_affinity: 0b11,
            priority: 10,
            threaded: true,
        })
        .expect("irq-thread");
        set_irq_affinity(0x60, 0b10).expect("affinity");

        suspend_device(idx).expect("suspend");
        hibernate_device(idx).expect("hibernate");
        resume_device(idx).expect("resume");

        let drv = DriverDescriptor {
            name: "nvme",
            kind: DriverKind::Storage,
            supports_class: DeviceClass::MassStorage,
            requires_dma: true,
        };
        let mut b = bind_driver(drv, &dev).expect("bind");
        b.state = DriverState::Faulted;
        let ev = report_driver_crash(idx, 0x77).expect("crash");
        assert!(ev.restart_count >= 1);
        restart_driver(&mut b).expect("restart");
        assert_eq!(b.state, DriverState::Active);

        let p = production_stats();
        assert!(p.1 >= 1);
        assert!(p.2 >= 1);
        assert!(p.4 >= 1);
        assert!(p.5 >= 1);
        assert!(p.6 >= 1);
    }
}
