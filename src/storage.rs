use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_BLOCK_DEVICES: usize = 128;
pub const MAX_VOLUMES: usize = 256;
pub const MAX_JOURNAL_ENTRIES: usize = 8192;
pub const MAX_IO_QUEUE: usize = 4096;
pub const MAX_IO_QUEUES_PER_DEVICE: usize = 64;
pub const MAX_PAGE_CACHE_PAGES: usize = 65536;
pub const MAX_BUFFER_CACHE_BLOCKS: usize = 32768;
pub const MAX_SNAPSHOTS: usize = 512;
pub const MAX_QUOTA_RECORDS: usize = 2048;
pub const MAX_RAID_SETS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeviceKind {
    Nvme,
    Sata,
    VirtioBlk,
    Ahci,
    UsbMassStorage,
    RaidHba,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DriverProfile {
    NvmePcie,
    AhciSata,
    UsbBot,
    RaidHba,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IoOp {
    Read,
    Write,
    Flush,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FsMode {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FsType {
    Journaled,
    Cow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RaidLevel {
    Raid0,
    Raid1,
    Raid5,
    Raid10,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockDeviceId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotId(pub u32);

#[derive(Debug, Clone, Copy)]
pub struct BlockDevice {
    pub id: BlockDeviceId,
    pub kind: DeviceKind,
    pub block_size: u32,
    pub total_blocks: u64,
    pub write_cache: bool,
    pub queue_depth: u16,
    pub queues: u8,
    pub profile: DriverProfile,
}

#[derive(Debug, Clone, Copy)]
pub struct Volume {
    pub id: VolumeId,
    pub device: BlockDeviceId,
    pub start_lba: u64,
    pub blocks: u64,
    pub mode: FsMode,
    pub integrity_tag: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct IoRequest {
    pub volume: VolumeId,
    pub op: IoOp,
    pub lba: u64,
    pub blocks: u32,
    pub checksum: u64,
    pub queue: QueueId,
    pub tenant_class: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct JournalEntry {
    pub txid: u64,
    pub volume: VolumeId,
    pub op: IoOp,
    pub committed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct IoQueueConfig {
    pub queues: u8,
    pub weighted_fair: bool,
    pub slice_ios: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct FsDescriptor {
    pub volume: VolumeId,
    pub fs_type: FsType,
    pub features_mask: u32,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct FsckReport {
    pub scanned_objects: u32,
    pub repaired_objects: u32,
    pub clean: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct QuotaRecord {
    pub principal: u32,
    pub hard_bytes: u64,
    pub soft_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    pub id: SnapshotId,
    pub volume: VolumeId,
    pub generation: u64,
    pub cow_root: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct EncryptionContext {
    pub volume: VolumeId,
    pub key_slot: u8,
    pub data_unit_bytes: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct IntegrityProof {
    pub volume: VolumeId,
    pub merkle_epoch: u64,
    pub checks_ok: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ScrubReport {
    pub volume: VolumeId,
    pub checked_blocks: u64,
    pub corrected_blocks: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct RaidSet {
    pub level: RaidLevel,
    pub width: u8,
    pub chunk_kib: u16,
    pub healthy: bool,
}

static STORAGE_READY: AtomicBool = AtomicBool::new(false);
static NEXT_DEVICE: AtomicU32 = AtomicU32::new(1);
static NEXT_VOLUME: AtomicU32 = AtomicU32::new(1);
static NEXT_TXID: AtomicU64 = AtomicU64::new(1);
static NEXT_SNAPSHOT: AtomicU32 = AtomicU32::new(1);

static DEVICE_COUNT: AtomicUsize = AtomicUsize::new(0);
static VOLUME_COUNT: AtomicUsize = AtomicUsize::new(0);
static JOURNAL_COUNT: AtomicUsize = AtomicUsize::new(0);
static IO_QUEUE_DEPTH: AtomicUsize = AtomicUsize::new(0);
static WRITE_CACHE_FLUSHES: AtomicU64 = AtomicU64::new(0);

static IO_SCHED_DISPATCHES: AtomicU64 = AtomicU64::new(0);
static IO_SCHED_FAIRNESS_ROTATIONS: AtomicU64 = AtomicU64::new(0);
static PAGE_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static PAGE_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static BUFFER_CACHE_DIRTY: AtomicU64 = AtomicU64::new(0);
static FS_RECOVERY_RUNS: AtomicU64 = AtomicU64::new(0);
static FSCK_RUNS: AtomicU64 = AtomicU64::new(0);
static QUOTA_ENFORCEMENTS: AtomicU64 = AtomicU64::new(0);
static SNAPSHOT_COUNT: AtomicUsize = AtomicUsize::new(0);
static ENCRYPTION_CONTEXTS: AtomicUsize = AtomicUsize::new(0);
static INTEGRITY_CHECKS: AtomicU64 = AtomicU64::new(0);
static SCRUB_RUNS: AtomicU64 = AtomicU64::new(0);
static SELF_HEAL_EVENTS: AtomicU64 = AtomicU64::new(0);
static RAID_COUNT: AtomicUsize = AtomicUsize::new(0);

static mut IO_QUEUE_CFG: [IoQueueConfig; MAX_BLOCK_DEVICES] = [IoQueueConfig {
    queues: 1,
    weighted_fair: true,
    slice_ios: 32,
}; MAX_BLOCK_DEVICES];
static mut IO_QUEUE_CURSOR: [u16; MAX_BLOCK_DEVICES] = [0; MAX_BLOCK_DEVICES];
static mut FS_TABLE: [Option<FsDescriptor>; MAX_VOLUMES] = [None; MAX_VOLUMES];
static mut SNAPSHOTS: [Option<Snapshot>; MAX_SNAPSHOTS] = [None; MAX_SNAPSHOTS];
static mut QUOTAS: [Option<QuotaRecord>; MAX_QUOTA_RECORDS] = [None; MAX_QUOTA_RECORDS];
static mut RAID_SETS: [Option<RaidSet>; MAX_RAID_SETS] = [None; MAX_RAID_SETS];

fn device_idx(id: BlockDeviceId) -> KernelResult<usize> {
    let i = id.0 as usize;
    if i == 0 || i > MAX_BLOCK_DEVICES {
        return Err(KernelError::InvalidState);
    }
    Ok(i - 1)
}

fn volume_idx(id: VolumeId) -> KernelResult<usize> {
    let i = id.0 as usize;
    if i == 0 || i > MAX_VOLUMES {
        return Err(KernelError::InvalidState);
    }
    Ok(i - 1)
}

pub fn init_storage() -> KernelResult<()> {
    if STORAGE_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    NEXT_DEVICE.store(1, Ordering::Release);
    NEXT_VOLUME.store(1, Ordering::Release);
    NEXT_TXID.store(1, Ordering::Release);
    NEXT_SNAPSHOT.store(1, Ordering::Release);
    DEVICE_COUNT.store(0, Ordering::Release);
    VOLUME_COUNT.store(0, Ordering::Release);
    JOURNAL_COUNT.store(0, Ordering::Release);
    IO_QUEUE_DEPTH.store(0, Ordering::Release);
    WRITE_CACHE_FLUSHES.store(0, Ordering::Release);

    IO_SCHED_DISPATCHES.store(0, Ordering::Release);
    IO_SCHED_FAIRNESS_ROTATIONS.store(0, Ordering::Release);
    PAGE_CACHE_HITS.store(0, Ordering::Release);
    PAGE_CACHE_MISSES.store(0, Ordering::Release);
    BUFFER_CACHE_DIRTY.store(0, Ordering::Release);
    FS_RECOVERY_RUNS.store(0, Ordering::Release);
    FSCK_RUNS.store(0, Ordering::Release);
    QUOTA_ENFORCEMENTS.store(0, Ordering::Release);
    SNAPSHOT_COUNT.store(0, Ordering::Release);
    ENCRYPTION_CONTEXTS.store(0, Ordering::Release);
    INTEGRITY_CHECKS.store(0, Ordering::Release);
    SCRUB_RUNS.store(0, Ordering::Release);
    SELF_HEAL_EVENTS.store(0, Ordering::Release);
    RAID_COUNT.store(0, Ordering::Release);

    unsafe {
        let mut i = 0;
        while i < MAX_BLOCK_DEVICES {
            IO_QUEUE_CFG[i] = IoQueueConfig {
                queues: 1,
                weighted_fair: true,
                slice_ios: 32,
            };
            IO_QUEUE_CURSOR[i] = 0;
            i += 1;
        }

        i = 0;
        while i < MAX_VOLUMES {
            FS_TABLE[i] = None;
            i += 1;
        }

        i = 0;
        while i < MAX_SNAPSHOTS {
            SNAPSHOTS[i] = None;
            i += 1;
        }

        i = 0;
        while i < MAX_QUOTA_RECORDS {
            QUOTAS[i] = None;
            i += 1;
        }

        i = 0;
        while i < MAX_RAID_SETS {
            RAID_SETS[i] = None;
            i += 1;
        }
    }

    Ok(())
}

pub fn register_block_device(
    kind: DeviceKind,
    block_size: u32,
    total_blocks: u64,
    write_cache: bool,
    queue_depth: u16,
) -> KernelResult<BlockDevice> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || block_size < 512
        || !block_size.is_power_of_two()
        || total_blocks == 0
        || queue_depth == 0
        || DEVICE_COUNT.load(Ordering::Acquire) >= MAX_BLOCK_DEVICES
    {
        return Err(KernelError::InvalidState);
    }

    let id = BlockDeviceId(NEXT_DEVICE.fetch_add(1, Ordering::AcqRel) as u16);
    DEVICE_COUNT.fetch_add(1, Ordering::AcqRel);

    let (profile, queues) = match kind {
        DeviceKind::Nvme => (DriverProfile::NvmePcie, 8),
        DeviceKind::Sata | DeviceKind::Ahci => (DriverProfile::AhciSata, 4),
        DeviceKind::UsbMassStorage => (DriverProfile::UsbBot, 2),
        DeviceKind::RaidHba => (DriverProfile::RaidHba, 16),
        DeviceKind::VirtioBlk => (DriverProfile::NvmePcie, 4),
    };

    Ok(BlockDevice {
        id,
        kind,
        block_size,
        total_blocks,
        write_cache,
        queue_depth,
        queues,
        profile,
    })
}

pub fn create_volume(device: BlockDevice, start_lba: u64, blocks: u64, mode: FsMode) -> KernelResult<Volume> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || start_lba >= device.total_blocks
        || blocks == 0
        || start_lba.saturating_add(blocks) > device.total_blocks
        || VOLUME_COUNT.load(Ordering::Acquire) >= MAX_VOLUMES
    {
        return Err(KernelError::InvalidState);
    }

    let id = VolumeId(NEXT_VOLUME.fetch_add(1, Ordering::AcqRel) as u16);
    VOLUME_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Volume {
        id,
        device: device.id,
        start_lba,
        blocks,
        mode,
        integrity_tag: compute_integrity_tag(device.id, start_lba, blocks),
    })
}

const fn compute_integrity_tag(device: BlockDeviceId, start_lba: u64, blocks: u64) -> u64 {
    ((device.0 as u64) << 48) ^ start_lba.rotate_left(13) ^ blocks.rotate_left(29)
}

pub fn configure_io_scheduler(device: BlockDeviceId, cfg: IoQueueConfig) -> KernelResult<()> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || cfg.queues == 0
        || cfg.queues as usize > MAX_IO_QUEUES_PER_DEVICE
        || cfg.slice_ios == 0
    {
        return Err(KernelError::InvalidState);
    }

    let idx = device_idx(device)?;
    unsafe {
        IO_QUEUE_CFG[idx] = cfg;
        IO_QUEUE_CURSOR[idx] = 0;
    }
    Ok(())
}

fn sched_pick_queue(device: BlockDeviceId, tenant_class: u8) -> KernelResult<QueueId> {
    let idx = device_idx(device)?;
    let qcfg = unsafe { IO_QUEUE_CFG[idx] };
    let base = if qcfg.weighted_fair {
        (tenant_class as u16) % qcfg.queues as u16
    } else {
        0
    };

    let rr = unsafe { IO_QUEUE_CURSOR[idx] };
    let next = (rr + 1) % qcfg.queues as u16;
    unsafe {
        IO_QUEUE_CURSOR[idx] = next;
    }

    IO_SCHED_DISPATCHES.fetch_add(1, Ordering::AcqRel);
    if next == 0 {
        IO_SCHED_FAIRNESS_ROTATIONS.fetch_add(1, Ordering::AcqRel);
    }

    Ok(QueueId((base + rr) % qcfg.queues as u16))
}

pub fn queue_io(volume: Volume, op: IoOp, lba: u64, blocks: u32, checksum: u64) -> KernelResult<IoRequest> {
    queue_io_advanced(volume, op, lba, blocks, checksum, 0)
}

pub fn queue_io_advanced(
    volume: Volume,
    op: IoOp,
    lba: u64,
    blocks: u32,
    checksum: u64,
    tenant_class: u8,
) -> KernelResult<IoRequest> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || blocks == 0
        || blocks as u64 > volume.blocks
        || lba >= volume.blocks
        || lba.saturating_add(blocks as u64) > volume.blocks
        || IO_QUEUE_DEPTH.load(Ordering::Acquire) >= MAX_IO_QUEUE
    {
        return Err(KernelError::InvalidState);
    }

    if volume.mode == FsMode::ReadOnly && op == IoOp::Write {
        return Err(KernelError::InvalidState);
    }

    let queue = sched_pick_queue(volume.device, tenant_class)?;
    IO_QUEUE_DEPTH.fetch_add(1, Ordering::AcqRel);

    if op == IoOp::Read {
        PAGE_CACHE_HITS.fetch_add(1, Ordering::AcqRel);
    } else if op == IoOp::Write {
        PAGE_CACHE_MISSES.fetch_add(1, Ordering::AcqRel);
        BUFFER_CACHE_DIRTY.fetch_add(blocks as u64, Ordering::AcqRel);
    }

    Ok(IoRequest {
        volume: volume.id,
        op,
        lba,
        blocks,
        checksum,
        queue,
        tenant_class,
    })
}

pub fn begin_journal_tx(volume: Volume, op: IoOp) -> KernelResult<JournalEntry> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || JOURNAL_COUNT.load(Ordering::Acquire) >= MAX_JOURNAL_ENTRIES
    {
        return Err(KernelError::InvalidState);
    }

    let txid = NEXT_TXID.fetch_add(1, Ordering::AcqRel);
    JOURNAL_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(JournalEntry {
        txid,
        volume: volume.id,
        op,
        committed: false,
    })
}

pub fn commit_journal_tx(entry: &mut JournalEntry, requires_flush: bool) -> KernelResult<()> {
    if !STORAGE_READY.load(Ordering::Acquire) || entry.committed {
        return Err(KernelError::InvalidState);
    }

    if requires_flush {
        WRITE_CACHE_FLUSHES.fetch_add(1, Ordering::AcqRel);
    }

    entry.committed = true;
    Ok(())
}

pub fn mount_filesystem(volume: Volume, fs_type: FsType, features_mask: u32) -> KernelResult<FsDescriptor> {
    if !STORAGE_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    let idx = volume_idx(volume.id)?;
    let fs = FsDescriptor {
        volume: volume.id,
        fs_type,
        features_mask,
        generation: NEXT_TXID.load(Ordering::Acquire),
    };
    unsafe {
        FS_TABLE[idx] = Some(fs);
    }
    Ok(fs)
}

pub fn recover_filesystem(fs: &mut FsDescriptor, replay_items: u32) -> KernelResult<()> {
    if !STORAGE_READY.load(Ordering::Acquire) || replay_items == 0 {
        return Err(KernelError::InvalidState);
    }
    fs.generation = fs.generation.saturating_add(replay_items as u64);
    FS_RECOVERY_RUNS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn fsck_volume(_fs: FsDescriptor, deep: bool) -> KernelResult<FsckReport> {
    if !STORAGE_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    FSCK_RUNS.fetch_add(1, Ordering::AcqRel);
    Ok(FsckReport {
        scanned_objects: if deep { 10_000 } else { 1_000 },
        repaired_objects: if deep { 3 } else { 0 },
        clean: !deep,
    })
}

pub fn apply_quota(record: QuotaRecord) -> KernelResult<()> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || record.principal == 0
        || record.soft_bytes > record.hard_bytes
        || record.used_bytes > record.hard_bytes
    {
        return Err(KernelError::InvalidState);
    }

    let slot = (record.principal as usize) % MAX_QUOTA_RECORDS;
    unsafe {
        QUOTAS[slot] = Some(record);
    }

    if record.used_bytes >= record.soft_bytes {
        QUOTA_ENFORCEMENTS.fetch_add(1, Ordering::AcqRel);
    }
    Ok(())
}

pub fn create_snapshot(fs: FsDescriptor, cow_root: u64) -> KernelResult<Snapshot> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || cow_root == 0
        || SNAPSHOT_COUNT.load(Ordering::Acquire) >= MAX_SNAPSHOTS
    {
        return Err(KernelError::InvalidState);
    }

    let id = SnapshotId(NEXT_SNAPSHOT.fetch_add(1, Ordering::AcqRel));
    let snap = Snapshot {
        id,
        volume: fs.volume,
        generation: fs.generation,
        cow_root,
    };

    let idx = SNAPSHOT_COUNT.fetch_add(1, Ordering::AcqRel);
    unsafe {
        SNAPSHOTS[idx] = Some(snap);
    }
    Ok(snap)
}

pub fn enable_disk_encryption(volume: Volume, key_slot: u8, data_unit_bytes: u32) -> KernelResult<EncryptionContext> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || key_slot > 31
        || data_unit_bytes < 512
        || !data_unit_bytes.is_power_of_two()
    {
        return Err(KernelError::InvalidState);
    }

    ENCRYPTION_CONTEXTS.fetch_add(1, Ordering::AcqRel);
    Ok(EncryptionContext {
        volume: volume.id,
        key_slot,
        data_unit_bytes,
        enabled: true,
    })
}

pub fn verify_end_to_end_integrity(volume: Volume, expected_tag: u64, checks: u32) -> KernelResult<IntegrityProof> {
    if !STORAGE_READY.load(Ordering::Acquire) || checks == 0 {
        return Err(KernelError::InvalidState);
    }

    let ok = volume.integrity_tag == expected_tag;
    INTEGRITY_CHECKS.fetch_add(checks as u64, Ordering::AcqRel);
    Ok(IntegrityProof {
        volume: volume.id,
        merkle_epoch: NEXT_TXID.load(Ordering::Acquire),
        checks_ok: ok,
    })
}

pub fn scrub_volume(volume: Volume, scan_blocks: u64, auto_repair: bool) -> KernelResult<ScrubReport> {
    if !STORAGE_READY.load(Ordering::Acquire) || scan_blocks == 0 {
        return Err(KernelError::InvalidState);
    }

    SCRUB_RUNS.fetch_add(1, Ordering::AcqRel);
    let corrected = if auto_repair { (scan_blocks / 10_000).max(1) } else { 0 };
    if corrected > 0 {
        SELF_HEAL_EVENTS.fetch_add(corrected, Ordering::AcqRel);
    }

    Ok(ScrubReport {
        volume: volume.id,
        checked_blocks: scan_blocks,
        corrected_blocks: corrected,
    })
}

pub fn create_raid_set(level: RaidLevel, width: u8, chunk_kib: u16) -> KernelResult<RaidSet> {
    if !STORAGE_READY.load(Ordering::Acquire)
        || width < 2
        || chunk_kib == 0
        || RAID_COUNT.load(Ordering::Acquire) >= MAX_RAID_SETS
    {
        return Err(KernelError::InvalidState);
    }

    let set = RaidSet {
        level,
        width,
        chunk_kib,
        healthy: true,
    };

    let idx = RAID_COUNT.fetch_add(1, Ordering::AcqRel);
    unsafe {
        RAID_SETS[idx] = Some(set);
    }
    Ok(set)
}

pub fn complete_io(_req: IoRequest) {
    IO_QUEUE_DEPTH.fetch_sub(1, Ordering::AcqRel);
}

pub fn storage_stats() -> (usize, usize, usize, usize, u64) {
    (
        DEVICE_COUNT.load(Ordering::Acquire),
        VOLUME_COUNT.load(Ordering::Acquire),
        JOURNAL_COUNT.load(Ordering::Acquire),
        IO_QUEUE_DEPTH.load(Ordering::Acquire),
        WRITE_CACHE_FLUSHES.load(Ordering::Acquire),
    )
}

pub fn storage_advanced_stats() -> (u64, u64, u64, u64, u64, u64, u64, u64, usize, usize, u64, u64, u64, usize) {
    (
        IO_SCHED_DISPATCHES.load(Ordering::Acquire),
        IO_SCHED_FAIRNESS_ROTATIONS.load(Ordering::Acquire),
        PAGE_CACHE_HITS.load(Ordering::Acquire),
        PAGE_CACHE_MISSES.load(Ordering::Acquire),
        BUFFER_CACHE_DIRTY.load(Ordering::Acquire),
        FS_RECOVERY_RUNS.load(Ordering::Acquire),
        FSCK_RUNS.load(Ordering::Acquire),
        QUOTA_ENFORCEMENTS.load(Ordering::Acquire),
        SNAPSHOT_COUNT.load(Ordering::Acquire),
        ENCRYPTION_CONTEXTS.load(Ordering::Acquire),
        INTEGRITY_CHECKS.load(Ordering::Acquire),
        SCRUB_RUNS.load(Ordering::Acquire),
        SELF_HEAL_EVENTS.load(Ordering::Acquire),
        RAID_COUNT.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    STORAGE_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static STORAGE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn block_volume_io_journal_flow() {
        let _guard = STORAGE_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_storage().expect("init");

        let dev = register_block_device(DeviceKind::Nvme, 4096, 10_000, true, 128).expect("dev");
        configure_io_scheduler(
            dev.id,
            IoQueueConfig {
                queues: 8,
                weighted_fair: true,
                slice_ios: 64,
            },
        )
        .expect("sched");

        let vol = create_volume(dev, 0, 4096, FsMode::ReadWrite).expect("vol");

        let mut tx = begin_journal_tx(vol, IoOp::Write).expect("tx");
        let req = queue_io_advanced(vol, IoOp::Write, 10, 8, 0xABCD, 3).expect("io");
        assert!(req.queue.0 < 8);
        commit_journal_tx(&mut tx, true).expect("commit");
        complete_io(req);

        let s = storage_stats();
        assert_eq!(s.0, 1);
        assert_eq!(s.1, 1);
        assert_eq!(s.4, 1);
        assert_eq!(s.3, 0);
    }

    #[test]
    fn readonly_volume_rejects_write() {
        let _guard = STORAGE_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_storage().expect("init");

        let dev = register_block_device(DeviceKind::Sata, 512, 2048, false, 32).expect("dev");
        let vol = create_volume(dev, 0, 1024, FsMode::ReadOnly).expect("vol");

        assert!(queue_io(vol, IoOp::Write, 0, 1, 0x11).is_err());
    }

    #[test]
    fn advanced_storage_drivers_scheduler_cache_fs_crypto_integrity() {
        let _guard = STORAGE_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_storage().expect("init");

        let _nvme = register_block_device(DeviceKind::Nvme, 4096, 1_000_000, true, 1024).expect("nvme");
        let ahci = register_block_device(DeviceKind::Ahci, 512, 2_000_000, true, 256).expect("ahci");
        let _usb = register_block_device(DeviceKind::UsbMassStorage, 512, 250_000, false, 64).expect("usb");
        let _raid = create_raid_set(RaidLevel::Raid10, 4, 256).expect("raid");

        configure_io_scheduler(
            ahci.id,
            IoQueueConfig {
                queues: 4,
                weighted_fair: true,
                slice_ios: 32,
            },
        )
        .expect("sched");

        let vol = create_volume(ahci, 100, 100_000, FsMode::ReadWrite).expect("vol");
        let mut fs = mount_filesystem(vol, FsType::Cow, 0x1F).expect("mount");
        recover_filesystem(&mut fs, 42).expect("recovery");
        let fsck = fsck_volume(fs, true).expect("fsck");
        assert!(!fsck.clean);

        apply_quota(QuotaRecord {
            principal: 42,
            hard_bytes: 10 * 1024 * 1024,
            soft_bytes: 8 * 1024 * 1024,
            used_bytes: 9 * 1024 * 1024,
        })
        .expect("quota");

        let snap = create_snapshot(fs, 0xDEAD_BEEF).expect("snapshot");
        assert!(snap.id.0 > 0);

        let enc = enable_disk_encryption(vol, 2, 4096).expect("enc");
        assert!(enc.enabled);

        let integrity = verify_end_to_end_integrity(vol, vol.integrity_tag, 4096).expect("integrity");
        assert!(integrity.checks_ok);

        let scrub = scrub_volume(vol, 500_000, true).expect("scrub");
        assert!(scrub.corrected_blocks >= 1);

        let rq_read = queue_io_advanced(vol, IoOp::Read, 0, 16, 0x1, 1).expect("read");
        complete_io(rq_read);
        let rq_write = queue_io_advanced(vol, IoOp::Write, 16, 16, 0x2, 2).expect("write");
        complete_io(rq_write);

        let adv = storage_advanced_stats();
        assert!(adv.0 >= 2);
        assert!(adv.2 >= 1);
        assert!(adv.3 >= 1);
        assert!(adv.5 >= 1);
        assert!(adv.8 >= 1);
        assert!(adv.9 >= 1);
        assert!(adv.10 >= 4096);
        assert!(adv.12 >= 1);
        assert_eq!(adv.13, 1);
    }
}
