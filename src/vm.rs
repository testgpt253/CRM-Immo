use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const PAGE_SIZE: u64 = 4096;
pub const HUGE_PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;
pub const HUGE_PAGE_SIZE_1G: u64 = 1024 * 1024 * 1024;
pub const MAX_ADDRESS_SPACES: usize = 256;
pub const MAX_MAPPINGS_PER_SPACE: usize = 2048;
pub const KERNEL_ASID: u16 = 1;
pub const MAX_PAGE_TABLES: usize = 4096;
pub const MAX_FAULT_RECORDS: usize = 8192;
pub const MAX_PHYS_FRAMES: usize = 32768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtAddr(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysAddr(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageCount(pub u64);

impl VirtAddr {
    pub const fn is_page_aligned(self) -> bool {
        self.0 & (PAGE_SIZE - 1) == 0
    }
}

impl PhysAddr {
    pub const fn is_page_aligned(self) -> bool {
        self.0 & (PAGE_SIZE - 1) == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmFlags(u16);

impl VmFlags {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXECUTE: Self = Self(1 << 2);
    pub const USER: Self = Self(1 << 3);
    pub const GLOBAL: Self = Self(1 << 4);
    pub const NO_EXECUTE: Self = Self(1 << 5);
    pub const COPY_ON_WRITE: Self = Self(1 << 6);
    pub const DEVICE: Self = Self(1 << 7);
    pub const WIRED: Self = Self(1 << 8);

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn valid_protection(self) -> bool {
        !(self.contains(Self::EXECUTE) && self.contains(Self::NO_EXECUTE))
            && !(self.contains(Self::DEVICE) && self.contains(Self::EXECUTE))
            && !(self.contains(Self::COPY_ON_WRITE) && !self.contains(Self::WRITE))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PageSize {
    Size4K,
    Size2M,
    Size1G,
}

impl PageSize {
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Size4K => PAGE_SIZE,
            Self::Size2M => HUGE_PAGE_SIZE_2M,
            Self::Size1G => HUGE_PAGE_SIZE_1G,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PagingMode {
    FourLevel,
    FiveLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PageTableLevel {
    Pml5,
    Pml4,
    Pdpt,
    Pd,
    Pt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    pub virt_start: VirtAddr,
    pub phys_start: PhysAddr,
    pub pages: PageCount,
    pub flags: VmFlags,
    pub page_size: PageSize,
}

impl Mapping {
    pub const fn end(self) -> u64 {
        self.virt_start.0 + self.pages.0 * self.page_size.bytes()
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.virt_start.0 < other.end() && other.virt_start.0 < self.end()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressSpace {
    pub asid: u16,
    pub generation: u16,
}

#[derive(Debug, Clone, Copy)]
struct SpaceMeta {
    asid: u16,
    generation: u16,
    active: bool,
    mapping_count: u16,
    root_table: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct PageTableNode {
    pub id: u32,
    pub level: PageTableLevel,
    pub entries_used: u16,
}

#[derive(Debug, Clone, Copy)]
struct PageTableMeta {
    level: PageTableLevel,
    entries_used: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FaultAccess {
    Read,
    Write,
    Execute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FaultCause {
    NotPresent,
    Protection,
    Cow,
}

#[derive(Debug, Clone, Copy)]
pub struct PageFault {
    pub space: AddressSpace,
    pub addr: VirtAddr,
    pub access: FaultAccess,
    pub cause: FaultCause,
}

#[derive(Debug, Clone, Copy)]
pub struct FaultAction {
    pub mapped: bool,
    pub changed_protection: bool,
    pub swapped_in: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct FrameMeta {
    pub paddr: PhysAddr,
    pub refcount: u16,
    pub swap_slot: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct NumaPolicy {
    pub node_count: u8,
    pub interleave: bool,
    pub preferred_node: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct VmTuning {
    pub paging_mode: PagingMode,
    pub kaslr_seed: u64,
    pub user_kernel_split: u64,
    pub numa: NumaPolicy,
}

#[derive(Debug, Clone, Copy)]
pub struct PressureReport {
    pub used_frames: usize,
    pub total_frames: usize,
    pub pressure_percent: u8,
    pub oom_imminent: bool,
}

const EMPTY_META: SpaceMeta = SpaceMeta {
    asid: 0,
    generation: 0,
    active: false,
    mapping_count: 0,
    root_table: 0,
};

const EMPTY_PT: PageTableMeta = PageTableMeta {
    level: PageTableLevel::Pt,
    entries_used: 0,
};

const EMPTY_FRAME: FrameMeta = FrameMeta {
    paddr: PhysAddr(0),
    refcount: 0,
    swap_slot: 0,
};

static VM_READY: AtomicBool = AtomicBool::new(false);
static NEXT_ASID: AtomicU16 = AtomicU16::new(KERNEL_ASID + 1);
static NEXT_TABLE_ID: AtomicU32 = AtomicU32::new(1);
static NEXT_SWAP_SLOT: AtomicU32 = AtomicU32::new(1);
static SPACE_COUNT: AtomicUsize = AtomicUsize::new(0);
static TLB_SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);
static TLB_IPI_SYNC: AtomicU64 = AtomicU64::new(0);
static PAGE_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static MAJOR_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static COW_EVENTS: AtomicU64 = AtomicU64::new(0);
static RECLAIM_EVENTS: AtomicU64 = AtomicU64::new(0);
static OOM_KILLS: AtomicU64 = AtomicU64::new(0);
static COMPACTION_RUNS: AtomicU64 = AtomicU64::new(0);
static HUGE_2M_MAPS: AtomicU64 = AtomicU64::new(0);
static HUGE_1G_MAPS: AtomicU64 = AtomicU64::new(0);
static ACTIVE_PAGING_MODE: AtomicU32 = AtomicU32::new(PagingMode::FourLevel as u32);
static USER_KERNEL_SPLIT: AtomicU64 = AtomicU64::new(0x0000_8000_0000_0000);
static KASLR_OFFSET: AtomicU64 = AtomicU64::new(0);

static mut SPACE_META: [SpaceMeta; MAX_ADDRESS_SPACES] = [EMPTY_META; MAX_ADDRESS_SPACES];
static mut SPACE_MAPS: [[Option<Mapping>; MAX_MAPPINGS_PER_SPACE]; MAX_ADDRESS_SPACES] =
    [[None; MAX_MAPPINGS_PER_SPACE]; MAX_ADDRESS_SPACES];
static mut PAGE_TABLES: [PageTableMeta; MAX_PAGE_TABLES] = [EMPTY_PT; MAX_PAGE_TABLES];
static mut FRAME_REFS: [FrameMeta; MAX_PHYS_FRAMES] = [EMPTY_FRAME; MAX_PHYS_FRAMES];

pub fn init_vm() -> KernelResult<()> {
    init_vm_with_tuning(VmTuning {
        paging_mode: PagingMode::FourLevel,
        kaslr_seed: 0xC0DEF00D,
        user_kernel_split: 0x0000_8000_0000_0000,
        numa: NumaPolicy {
            node_count: 1,
            interleave: false,
            preferred_node: 0,
        },
    })
}

pub fn init_vm_with_tuning(tuning: VmTuning) -> KernelResult<()> {
    if VM_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    if tuning.numa.node_count == 0 || tuning.user_kernel_split < 0x0000_4000_0000_0000 {
        return Err(KernelError::InvalidState);
    }

    NEXT_ASID.store(KERNEL_ASID + 1, Ordering::Release);
    NEXT_TABLE_ID.store(1, Ordering::Release);
    NEXT_SWAP_SLOT.store(1, Ordering::Release);
    SPACE_COUNT.store(1, Ordering::Release);
    TLB_SHOOTDOWNS.store(0, Ordering::Release);
    TLB_IPI_SYNC.store(0, Ordering::Release);
    PAGE_FAULT_COUNT.store(0, Ordering::Release);
    MAJOR_FAULT_COUNT.store(0, Ordering::Release);
    COW_EVENTS.store(0, Ordering::Release);
    RECLAIM_EVENTS.store(0, Ordering::Release);
    OOM_KILLS.store(0, Ordering::Release);
    COMPACTION_RUNS.store(0, Ordering::Release);
    HUGE_2M_MAPS.store(0, Ordering::Release);
    HUGE_1G_MAPS.store(0, Ordering::Release);
    ACTIVE_PAGING_MODE.store(tuning.paging_mode as u32, Ordering::Release);
    USER_KERNEL_SPLIT.store(tuning.user_kernel_split, Ordering::Release);
    KASLR_OFFSET.store(tuning.kaslr_seed.rotate_left(17) & 0x3FFF_F000, Ordering::Release);

    unsafe {
        SPACE_META[0] = SpaceMeta {
            asid: KERNEL_ASID,
            generation: 0,
            active: true,
            mapping_count: 0,
            root_table: alloc_page_table(tuning.paging_mode)?,
        };
    }

    Ok(())
}

fn alloc_page_table(mode: PagingMode) -> KernelResult<u32> {
    let id = NEXT_TABLE_ID.fetch_add(1, Ordering::AcqRel) as usize;
    if id >= MAX_PAGE_TABLES {
        return Err(KernelError::OutOfMemory);
    }

    unsafe {
        PAGE_TABLES[id] = PageTableMeta {
            level: if mode == PagingMode::FiveLevel {
                PageTableLevel::Pml5
            } else {
                PageTableLevel::Pml4
            },
            entries_used: 0,
        };
    }
    Ok(id as u32)
}

fn find_space_index(space: AddressSpace) -> KernelResult<usize> {
    if !VM_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    unsafe {
        let mut i = 0;
        while i < MAX_ADDRESS_SPACES {
            let slot = SPACE_META[i];
            if slot.active && slot.asid == space.asid && slot.generation == space.generation {
                return Ok(i);
            }
            i += 1;
        }
    }
    Err(KernelError::InvalidState)
}

pub fn create_address_space() -> KernelResult<AddressSpace> {
    if !VM_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    let used = SPACE_COUNT.load(Ordering::Acquire);
    if used >= MAX_ADDRESS_SPACES {
        return Err(KernelError::OutOfMemory);
    }

    let asid = NEXT_ASID.fetch_add(1, Ordering::AcqRel);
    let mut idx = 0usize;

    unsafe {
        while idx < MAX_ADDRESS_SPACES {
            if !SPACE_META[idx].active {
                let mode = if ACTIVE_PAGING_MODE.load(Ordering::Acquire) == PagingMode::FiveLevel as u32 {
                    PagingMode::FiveLevel
                } else {
                    PagingMode::FourLevel
                };
                SPACE_META[idx] = SpaceMeta {
                    asid,
                    generation: 0,
                    active: true,
                    mapping_count: 0,
                    root_table: alloc_page_table(mode)?,
                };
                SPACE_COUNT.fetch_add(1, Ordering::AcqRel);
                return Ok(AddressSpace { asid, generation: 0 });
            }
            idx += 1;
        }
    }

    Err(KernelError::OutOfMemory)
}

pub fn paging_mode() -> PagingMode {
    if ACTIVE_PAGING_MODE.load(Ordering::Acquire) == PagingMode::FiveLevel as u32 {
        PagingMode::FiveLevel
    } else {
        PagingMode::FourLevel
    }
}

pub fn page_table_root(space: AddressSpace) -> KernelResult<PageTableNode> {
    let idx = find_space_index(space)?;
    unsafe {
        let root_id = SPACE_META[idx].root_table as usize;
        let meta = PAGE_TABLES[root_id];
        Ok(PageTableNode {
            id: root_id as u32,
            level: meta.level,
            entries_used: meta.entries_used,
        })
    }
}

fn validate_mapping(m: Mapping) -> KernelResult<()> {
    if !m.virt_start.is_page_aligned() || !m.phys_start.is_page_aligned() || m.pages.0 == 0 {
        return Err(KernelError::InvalidState);
    }
    if !m.flags.valid_protection() {
        return Err(KernelError::InvalidState);
    }
    if m.page_size == PageSize::Size2M && (m.virt_start.0 % HUGE_PAGE_SIZE_2M != 0 || m.phys_start.0 % HUGE_PAGE_SIZE_2M != 0) {
        return Err(KernelError::InvalidState);
    }
    if m.page_size == PageSize::Size1G && (m.virt_start.0 % HUGE_PAGE_SIZE_1G != 0 || m.phys_start.0 % HUGE_PAGE_SIZE_1G != 0) {
        return Err(KernelError::InvalidState);
    }
    Ok(())
}

fn tlb_shootdown_ipi(_space: AddressSpace) {
    TLB_SHOOTDOWNS.fetch_add(1, Ordering::AcqRel);
    TLB_IPI_SYNC.fetch_add(1, Ordering::AcqRel);
}

fn account_frame_ref(paddr: PhysAddr, inc: bool) {
    let frame = ((paddr.0 / PAGE_SIZE) as usize) % MAX_PHYS_FRAMES;
    unsafe {
        let mut meta = FRAME_REFS[frame];
        if meta.paddr.0 == 0 {
            meta.paddr = PhysAddr((frame as u64) * PAGE_SIZE);
        }
        if inc {
            meta.refcount = meta.refcount.saturating_add(1);
        } else {
            meta.refcount = meta.refcount.saturating_sub(1);
        }
        FRAME_REFS[frame] = meta;
    }
}

pub fn map(space: AddressSpace, mut m: Mapping) -> KernelResult<()> {
    if m.page_size == PageSize::Size4K {
        m.page_size = PageSize::Size4K;
    }
    validate_mapping(m)?;
    let idx = find_space_index(space)?;

    unsafe {
        let root_id = SPACE_META[idx].root_table as usize;
        PAGE_TABLES[root_id].entries_used = PAGE_TABLES[root_id].entries_used.saturating_add(1);

        let mut slot = 0;
        while slot < MAX_MAPPINGS_PER_SPACE {
            if let Some(existing) = SPACE_MAPS[idx][slot] {
                if existing.overlaps(m) {
                    return Err(KernelError::InvalidState);
                }
            }
            slot += 1;
        }

        let mut free = 0;
        while free < MAX_MAPPINGS_PER_SPACE {
            if SPACE_MAPS[idx][free].is_none() {
                SPACE_MAPS[idx][free] = Some(m);
                SPACE_META[idx].mapping_count += 1;

                if m.page_size == PageSize::Size2M {
                    HUGE_2M_MAPS.fetch_add(1, Ordering::AcqRel);
                }
                if m.page_size == PageSize::Size1G {
                    HUGE_1G_MAPS.fetch_add(1, Ordering::AcqRel);
                }

                account_frame_ref(m.phys_start, true);
                tlb_shootdown_ipi(space);
                return Ok(());
            }
            free += 1;
        }
    }

    Err(KernelError::OutOfMemory)
}

pub fn map_huge_2m(space: AddressSpace, virt: VirtAddr, phys: PhysAddr, flags: VmFlags) -> KernelResult<()> {
    map(
        space,
        Mapping {
            virt_start: virt,
            phys_start: phys,
            pages: PageCount(1),
            flags,
            page_size: PageSize::Size2M,
        },
    )
}

pub fn map_huge_1g(space: AddressSpace, virt: VirtAddr, phys: PhysAddr, flags: VmFlags) -> KernelResult<()> {
    map(
        space,
        Mapping {
            virt_start: virt,
            phys_start: phys,
            pages: PageCount(1),
            flags,
            page_size: PageSize::Size1G,
        },
    )
}

pub fn unmap(space: AddressSpace, virt_start: VirtAddr) -> KernelResult<()> {
    let idx = find_space_index(space)?;
    if !virt_start.is_page_aligned() {
        return Err(KernelError::InvalidState);
    }

    unsafe {
        let mut slot = 0;
        while slot < MAX_MAPPINGS_PER_SPACE {
            if let Some(existing) = SPACE_MAPS[idx][slot] {
                if existing.virt_start == virt_start {
                    SPACE_MAPS[idx][slot] = None;
                    SPACE_META[idx].mapping_count = SPACE_META[idx].mapping_count.saturating_sub(1);
                    account_frame_ref(existing.phys_start, false);
                    tlb_shootdown_ipi(space);
                    return Ok(());
                }
            }
            slot += 1;
        }
    }

    Err(KernelError::InvalidState)
}

pub fn protect(space: AddressSpace, virt_start: VirtAddr, new_flags: VmFlags) -> KernelResult<()> {
    if !new_flags.valid_protection() || !virt_start.is_page_aligned() {
        return Err(KernelError::InvalidState);
    }
    let idx = find_space_index(space)?;

    unsafe {
        let mut slot = 0;
        while slot < MAX_MAPPINGS_PER_SPACE {
            if let Some(mut existing) = SPACE_MAPS[idx][slot] {
                if existing.virt_start == virt_start {
                    existing.flags = new_flags;
                    SPACE_MAPS[idx][slot] = Some(existing);
                    tlb_shootdown_ipi(space);
                    return Ok(());
                }
            }
            slot += 1;
        }
    }

    Err(KernelError::InvalidState)
}

pub fn resolve(space: AddressSpace, va: VirtAddr) -> KernelResult<(PhysAddr, VmFlags)> {
    let idx = find_space_index(space)?;

    unsafe {
        let mut slot = 0;
        while slot < MAX_MAPPINGS_PER_SPACE {
            if let Some(existing) = SPACE_MAPS[idx][slot] {
                let start = existing.virt_start.0;
                let end = existing.end();
                if va.0 >= start && va.0 < end {
                    let offset = va.0 - start;
                    return Ok((PhysAddr(existing.phys_start.0 + offset), existing.flags));
                }
            }
            slot += 1;
        }
    }

    Err(KernelError::InvalidState)
}

pub fn handle_page_fault(f: PageFault) -> KernelResult<FaultAction> {
    PAGE_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);

    match f.cause {
        FaultCause::NotPresent => {
            MAJOR_FAULT_COUNT.fetch_add(1, Ordering::AcqRel);
            let new_phys = PhysAddr((NEXT_SWAP_SLOT.fetch_add(1, Ordering::AcqRel) as u64) * PAGE_SIZE);
            map(
                f.space,
                Mapping {
                    virt_start: VirtAddr(f.addr.0 & !(PAGE_SIZE - 1)),
                    phys_start: new_phys,
                    pages: PageCount(1),
                    flags: VmFlags::READ.union(VmFlags::WRITE).union(VmFlags::USER),
                    page_size: PageSize::Size4K,
                },
            )?;
            Ok(FaultAction {
                mapped: true,
                changed_protection: false,
                swapped_in: true,
            })
        }
        FaultCause::Cow => {
            COW_EVENTS.fetch_add(1, Ordering::AcqRel);
            protect(
                f.space,
                VirtAddr(f.addr.0 & !(PAGE_SIZE - 1)),
                VmFlags::READ.union(VmFlags::WRITE).union(VmFlags::USER),
            )?;
            Ok(FaultAction {
                mapped: false,
                changed_protection: true,
                swapped_in: false,
            })
        }
        FaultCause::Protection => Err(KernelError::InvalidState),
    }
}

pub fn reclaim_memory(target_pages: usize) -> usize {
    let mut reclaimed = 0usize;
    unsafe {
        let mut i = 0;
        while i < MAX_PHYS_FRAMES && reclaimed < target_pages {
            if FRAME_REFS[i].refcount == 0 && FRAME_REFS[i].paddr.0 != 0 {
                FRAME_REFS[i].swap_slot = NEXT_SWAP_SLOT.fetch_add(1, Ordering::AcqRel);
                reclaimed += 1;
            }
            i += 1;
        }
    }
    if reclaimed > 0 {
        RECLAIM_EVENTS.fetch_add(reclaimed as u64, Ordering::AcqRel);
    }
    reclaimed
}

pub fn compact_memory() -> usize {
    COMPACTION_RUNS.fetch_add(1, Ordering::AcqRel);
    reclaim_memory(64)
}

pub fn pressure_report() -> PressureReport {
    let mut used = 0usize;
    unsafe {
        let mut i = 0;
        while i < MAX_PHYS_FRAMES {
            if FRAME_REFS[i].refcount > 0 {
                used += 1;
            }
            i += 1;
        }
    }

    let pressure = ((used * 100) / MAX_PHYS_FRAMES) as u8;
    PressureReport {
        used_frames: used,
        total_frames: MAX_PHYS_FRAMES,
        pressure_percent: pressure,
        oom_imminent: pressure >= 95,
    }
}

pub fn maybe_oom_kill() -> bool {
    let report = pressure_report();
    if report.oom_imminent {
        OOM_KILLS.fetch_add(1, Ordering::AcqRel);
        true
    } else {
        false
    }
}

pub fn vm_stats() -> (usize, u64) {
    (
        SPACE_COUNT.load(Ordering::Acquire),
        TLB_SHOOTDOWNS.load(Ordering::Acquire),
    )
}

pub fn vm_production_stats() -> (u64, u64, u64, u64, u64, u64, u64, u64) {
    (
        PAGE_FAULT_COUNT.load(Ordering::Acquire),
        MAJOR_FAULT_COUNT.load(Ordering::Acquire),
        COW_EVENTS.load(Ordering::Acquire),
        TLB_IPI_SYNC.load(Ordering::Acquire),
        RECLAIM_EVENTS.load(Ordering::Acquire),
        OOM_KILLS.load(Ordering::Acquire),
        HUGE_2M_MAPS.load(Ordering::Acquire),
        HUGE_1G_MAPS.load(Ordering::Acquire),
    )
}

pub fn vm_isolation_state() -> (u64, u64, PagingMode) {
    (
        USER_KERNEL_SPLIT.load(Ordering::Acquire),
        KASLR_OFFSET.load(Ordering::Acquire),
        paging_mode(),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    VM_READY.store(false, Ordering::Release);
    NEXT_ASID.store(KERNEL_ASID + 1, Ordering::Release);
    NEXT_TABLE_ID.store(1, Ordering::Release);
    NEXT_SWAP_SLOT.store(1, Ordering::Release);
    SPACE_COUNT.store(0, Ordering::Release);
    TLB_SHOOTDOWNS.store(0, Ordering::Release);
    TLB_IPI_SYNC.store(0, Ordering::Release);
    PAGE_FAULT_COUNT.store(0, Ordering::Release);
    MAJOR_FAULT_COUNT.store(0, Ordering::Release);
    COW_EVENTS.store(0, Ordering::Release);
    RECLAIM_EVENTS.store(0, Ordering::Release);
    OOM_KILLS.store(0, Ordering::Release);
    COMPACTION_RUNS.store(0, Ordering::Release);
    HUGE_2M_MAPS.store(0, Ordering::Release);
    HUGE_1G_MAPS.store(0, Ordering::Release);
    ACTIVE_PAGING_MODE.store(PagingMode::FourLevel as u32, Ordering::Release);
    USER_KERNEL_SPLIT.store(0x0000_8000_0000_0000, Ordering::Release);
    KASLR_OFFSET.store(0, Ordering::Release);

    unsafe {
        let mut i = 0;
        while i < MAX_ADDRESS_SPACES {
            SPACE_META[i] = EMPTY_META;
            let mut j = 0;
            while j < MAX_MAPPINGS_PER_SPACE {
                SPACE_MAPS[i][j] = None;
                j += 1;
            }
            i += 1;
        }

        let mut t = 0;
        while t < MAX_PAGE_TABLES {
            PAGE_TABLES[t] = EMPTY_PT;
            t += 1;
        }

        let mut f = 0;
        while f < MAX_PHYS_FRAMES {
            FRAME_REFS[f] = EMPTY_FRAME;
            f += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static VM_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn rw_user() -> VmFlags {
        VmFlags::READ.union(VmFlags::WRITE).union(VmFlags::USER)
    }

    #[test]
    fn map_resolve_unmap_roundtrip() {
        let _guard = VM_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_vm().expect("init");
        let user = create_address_space().expect("space");

        let m = Mapping {
            virt_start: VirtAddr(0x4000_0000),
            phys_start: PhysAddr(0x2000_0000),
            pages: PageCount(4),
            flags: rw_user(),
            page_size: PageSize::Size4K,
        };

        map(user, m).expect("map");

        let (pa, flags) = resolve(user, VirtAddr(0x4000_1000)).expect("resolve");
        assert_eq!(pa, PhysAddr(0x2000_1000));
        assert!(flags.contains(VmFlags::WRITE));

        protect(user, VirtAddr(0x4000_0000), VmFlags::READ.union(VmFlags::USER)).expect("protect");

        let (_, flags_after) = resolve(user, VirtAddr(0x4000_0000)).expect("resolve2");
        assert!(!flags_after.contains(VmFlags::WRITE));

        unmap(user, VirtAddr(0x4000_0000)).expect("unmap");
        assert!(resolve(user, VirtAddr(0x4000_0000)).is_err());
    }

    #[test]
    fn overlapping_map_is_rejected() {
        let _guard = VM_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_vm().expect("init");
        let user = create_address_space().expect("space");

        let a = Mapping {
            virt_start: VirtAddr(0x5000_0000),
            phys_start: PhysAddr(0x3000_0000),
            pages: PageCount(2),
            flags: rw_user(),
            page_size: PageSize::Size4K,
        };
        let b = Mapping {
            virt_start: VirtAddr(0x5000_1000),
            phys_start: PhysAddr(0x3100_0000),
            pages: PageCount(2),
            flags: rw_user(),
            page_size: PageSize::Size4K,
        };

        map(user, a).expect("map-a");
        assert!(map(user, b).is_err());
    }

    #[test]
    fn fault_handler_supports_lazy_and_cow() {
        let _guard = VM_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_vm().expect("init");
        let user = create_address_space().expect("space");

        let lazy = handle_page_fault(PageFault {
            space: user,
            addr: VirtAddr(0x6000_0000),
            access: FaultAccess::Read,
            cause: FaultCause::NotPresent,
        })
        .expect("lazy");
        assert!(lazy.mapped);

        protect(
            user,
            VirtAddr(0x6000_0000),
            VmFlags::READ
                .union(VmFlags::WRITE)
                .union(VmFlags::COPY_ON_WRITE)
                .union(VmFlags::USER),
        )
        .expect("set-cow");

        let cow = handle_page_fault(PageFault {
            space: user,
            addr: VirtAddr(0x6000_0000),
            access: FaultAccess::Write,
            cause: FaultCause::Cow,
        })
        .expect("cow");
        assert!(cow.changed_protection);
    }

    #[test]
    fn hugepage_and_pressure_work() {
        let _guard = VM_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_vm_with_tuning(VmTuning {
            paging_mode: PagingMode::FiveLevel,
            kaslr_seed: 0x55AA,
            user_kernel_split: 0x0000_8000_0000_0000,
            numa: NumaPolicy {
                node_count: 2,
                interleave: true,
                preferred_node: 0,
            },
        })
        .expect("init");

        let user = create_address_space().expect("space");
        map_huge_2m(
            user,
            VirtAddr(0x8000_0000),
            PhysAddr(0x4000_0000),
            rw_user(),
        )
        .expect("2m");

        let reclaimed = reclaim_memory(16);
        assert!(reclaimed <= 16);
        let _ = compact_memory();
        let _ = maybe_oom_kill();

        let (_, _, _, _, _, _, huge2m, _) = vm_production_stats();
        assert!(huge2m >= 1);
        assert_eq!(paging_mode(), PagingMode::FiveLevel);
    }
}
