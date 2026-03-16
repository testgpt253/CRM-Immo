use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_COMPONENTS: usize = 1024;
pub const MAX_DEPENDENCIES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ComponentKind {
    KernelCore,
    UserlandPlatform,
    SystemService,
    StoreUpdateInfra,
    ToolingSdk,
    TelemetryBackend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentId(pub u16);

#[derive(Debug, Clone, Copy)]
pub struct AbiVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct AbiContract {
    pub provider: ComponentId,
    pub consumer: ComponentId,
    pub api_hash: u64,
    pub min_version: AbiVersion,
    pub max_version: AbiVersion,
    pub backward_compatible: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ComponentDescriptor {
    pub id: ComponentId,
    pub kind: ComponentKind,
    pub name_hash: u64,
    pub version: AbiVersion,
    pub entry_hash: u64,
    pub running: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DependencyEdge {
    pub from: ComponentId,
    pub to: ComponentId,
    pub required: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct WiringReport {
    pub edges_checked: u32,
    pub compatible_edges: u32,
    pub incompatible_edges: u32,
}

static PRODUCT_READY: AtomicBool = AtomicBool::new(false);
static NEXT_COMPONENT: AtomicU16 = AtomicU16::new(1);
static COMPONENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static DEPENDENCY_COUNT: AtomicUsize = AtomicUsize::new(0);
static ABI_NEGOTIATIONS: AtomicUsize = AtomicUsize::new(0);
static ABI_FAILURES: AtomicUsize = AtomicUsize::new(0);
static WIRED_SYSTEMS: AtomicUsize = AtomicUsize::new(0);
static ABI_SCHEMA_EPOCH: AtomicU32 = AtomicU32::new(1);
static TOPOLOGY_HASH: AtomicU64 = AtomicU64::new(0);

static mut COMPONENTS: [Option<ComponentDescriptor>; MAX_COMPONENTS] = [None; MAX_COMPONENTS];
static mut DEPENDENCIES: [Option<DependencyEdge>; MAX_DEPENDENCIES] = [None; MAX_DEPENDENCIES];

fn comp_idx(id: ComponentId) -> KernelResult<usize> {
    let v = id.0 as usize;
    if v == 0 || v > MAX_COMPONENTS {
        return Err(KernelError::InvalidState);
    }
    Ok(v - 1)
}

fn version_ge(lhs: AbiVersion, rhs: AbiVersion) -> bool {
    (lhs.major, lhs.minor, lhs.patch) >= (rhs.major, rhs.minor, rhs.patch)
}

fn version_le(lhs: AbiVersion, rhs: AbiVersion) -> bool {
    (lhs.major, lhs.minor, lhs.patch) <= (rhs.major, rhs.minor, rhs.patch)
}

pub fn init_product_plane() -> KernelResult<()> {
    if PRODUCT_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    NEXT_COMPONENT.store(1, Ordering::Release);
    COMPONENT_COUNT.store(0, Ordering::Release);
    DEPENDENCY_COUNT.store(0, Ordering::Release);
    ABI_NEGOTIATIONS.store(0, Ordering::Release);
    ABI_FAILURES.store(0, Ordering::Release);
    WIRED_SYSTEMS.store(0, Ordering::Release);
    ABI_SCHEMA_EPOCH.store(1, Ordering::Release);
    TOPOLOGY_HASH.store(0, Ordering::Release);

    unsafe {
        let mut i = 0;
        while i < MAX_COMPONENTS {
            COMPONENTS[i] = None;
            i += 1;
        }
        i = 0;
        while i < MAX_DEPENDENCIES {
            DEPENDENCIES[i] = None;
            i += 1;
        }
    }

    Ok(())
}

pub fn register_component(
    kind: ComponentKind,
    name_hash: u64,
    version: AbiVersion,
    entry_hash: u64,
) -> KernelResult<ComponentDescriptor> {
    if !PRODUCT_READY.load(Ordering::Acquire)
        || name_hash == 0
        || entry_hash == 0
        || version.major == 0
        || COMPONENT_COUNT.load(Ordering::Acquire) >= MAX_COMPONENTS
    {
        return Err(KernelError::InvalidState);
    }

    let id = ComponentId(NEXT_COMPONENT.fetch_add(1, Ordering::AcqRel));
    let desc = ComponentDescriptor {
        id,
        kind,
        name_hash,
        version,
        entry_hash,
        running: true,
    };

    let idx = comp_idx(id)?;
    unsafe {
        COMPONENTS[idx] = Some(desc);
    }
    COMPONENT_COUNT.fetch_add(1, Ordering::AcqRel);

    let topo = TOPOLOGY_HASH.load(Ordering::Acquire);
    TOPOLOGY_HASH.store(topo.rotate_left(5) ^ name_hash ^ entry_hash, Ordering::Release);
    Ok(desc)
}

pub fn add_dependency(from: ComponentId, to: ComponentId, required: bool) -> KernelResult<()> {
    if !PRODUCT_READY.load(Ordering::Acquire)
        || DEPENDENCY_COUNT.load(Ordering::Acquire) >= MAX_DEPENDENCIES
    {
        return Err(KernelError::InvalidState);
    }

    let _ = comp_idx(from)?;
    let _ = comp_idx(to)?;

    let idx = DEPENDENCY_COUNT.fetch_add(1, Ordering::AcqRel);
    unsafe {
        DEPENDENCIES[idx] = Some(DependencyEdge { from, to, required });
    }
    Ok(())
}

pub fn negotiate_abi(contract: AbiContract) -> KernelResult<()> {
    if !PRODUCT_READY.load(Ordering::Acquire) || contract.api_hash == 0 {
        return Err(KernelError::InvalidState);
    }

    let pidx = comp_idx(contract.provider)?;
    let cidx = comp_idx(contract.consumer)?;
    let (provider, consumer) = unsafe { (COMPONENTS[pidx], COMPONENTS[cidx]) };
    let (provider, consumer) = match (provider, consumer) {
        (Some(p), Some(c)) => (p, c),
        _ => return Err(KernelError::InvalidState),
    };

    ABI_NEGOTIATIONS.fetch_add(1, Ordering::AcqRel);

    let in_range = version_ge(provider.version, contract.min_version) && version_le(provider.version, contract.max_version);
    let major_ok = contract.backward_compatible || provider.version.major == consumer.version.major;

    if !in_range || !major_ok {
        ABI_FAILURES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    Ok(())
}

pub fn wire_component_stack() -> KernelResult<WiringReport> {
    if !PRODUCT_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    let mut checked = 0u32;
    let mut ok = 0u32;
    let mut bad = 0u32;

    unsafe {
        let total = DEPENDENCY_COUNT.load(Ordering::Acquire);
        let mut i = 0;
        while i < total {
            if let Some(edge) = DEPENDENCIES[i] {
                checked += 1;
                let from_ok = COMPONENTS[comp_idx(edge.from)?].is_some();
                let to_ok = COMPONENTS[comp_idx(edge.to)?].is_some();
                if from_ok && to_ok {
                    ok += 1;
                } else if edge.required {
                    bad += 1;
                }
            }
            i += 1;
        }
    }

    if bad > 0 {
        return Err(KernelError::InvalidState);
    }

    WIRED_SYSTEMS.fetch_add(1, Ordering::AcqRel);
    ABI_SCHEMA_EPOCH.fetch_add(1, Ordering::AcqRel);

    Ok(WiringReport {
        edges_checked: checked,
        compatible_edges: ok,
        incompatible_edges: bad,
    })
}

pub fn product_arch_stats() -> (usize, usize, usize, usize, usize, u32, u64) {
    (
        COMPONENT_COUNT.load(Ordering::Acquire),
        DEPENDENCY_COUNT.load(Ordering::Acquire),
        ABI_NEGOTIATIONS.load(Ordering::Acquire),
        ABI_FAILURES.load(Ordering::Acquire),
        WIRED_SYSTEMS.load(Ordering::Acquire),
        ABI_SCHEMA_EPOCH.load(Ordering::Acquire),
        TOPOLOGY_HASH.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    PRODUCT_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static PRODUCT_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn multi_component_architecture_and_abi_wiring_flow() {
        let _guard = PRODUCT_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_product_plane().expect("init");

        let kernel = register_component(
            ComponentKind::KernelCore,
            0x11,
            AbiVersion { major: 1, minor: 0, patch: 0 },
            0x101,
        )
        .expect("kernel");
        let userland = register_component(
            ComponentKind::UserlandPlatform,
            0x22,
            AbiVersion { major: 1, minor: 2, patch: 0 },
            0x202,
        )
        .expect("userland");
        let services = register_component(
            ComponentKind::SystemService,
            0x33,
            AbiVersion { major: 1, minor: 1, patch: 3 },
            0x303,
        )
        .expect("services");
        let store = register_component(
            ComponentKind::StoreUpdateInfra,
            0x44,
            AbiVersion { major: 1, minor: 0, patch: 5 },
            0x404,
        )
        .expect("store");
        let tooling = register_component(
            ComponentKind::ToolingSdk,
            0x55,
            AbiVersion { major: 1, minor: 3, patch: 1 },
            0x505,
        )
        .expect("tooling");
        let telemetry = register_component(
            ComponentKind::TelemetryBackend,
            0x66,
            AbiVersion { major: 1, minor: 0, patch: 9 },
            0x606,
        )
        .expect("telemetry");

        add_dependency(userland.id, kernel.id, true).expect("dep1");
        add_dependency(services.id, userland.id, true).expect("dep2");
        add_dependency(store.id, services.id, true).expect("dep3");
        add_dependency(tooling.id, store.id, false).expect("dep4");
        add_dependency(telemetry.id, services.id, true).expect("dep5");

        negotiate_abi(AbiContract {
            provider: kernel.id,
            consumer: userland.id,
            api_hash: 0xAAAA,
            min_version: AbiVersion { major: 1, minor: 0, patch: 0 },
            max_version: AbiVersion { major: 1, minor: 9, patch: 9 },
            backward_compatible: true,
        })
        .expect("abi1");

        negotiate_abi(AbiContract {
            provider: services.id,
            consumer: telemetry.id,
            api_hash: 0xBBBB,
            min_version: AbiVersion { major: 1, minor: 0, patch: 0 },
            max_version: AbiVersion { major: 1, minor: 9, patch: 9 },
            backward_compatible: false,
        })
        .expect("abi2");

        let report = wire_component_stack().expect("wire");
        assert_eq!(report.incompatible_edges, 0);
        assert!(report.compatible_edges >= 5);

        let st = product_arch_stats();
        assert_eq!(st.0, 6);
        assert!(st.1 >= 5);
        assert!(st.2 >= 2);
        assert_eq!(st.3, 0);
        assert!(st.4 >= 1);
        assert!(st.5 >= 2);
        assert!(st.6 != 0);
    }
}
