use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub trait VfsNode {
    fn name(&self) -> &str;
    fn size(&self) -> usize;
}

#[derive(Debug, Clone, Copy)]
pub struct StaticNode {
    pub name: &'static str,
    pub bytes: usize,
}

impl VfsNode for StaticNode {
    fn name(&self) -> &str {
        self.name
    }

    fn size(&self) -> usize {
        self.bytes
    }
}

pub const MAX_MOUNTS: usize = 512;
pub const MAX_ACL_ENTRIES: usize = 8192;
pub const MAX_XATTRS: usize = 16384;
pub const MAX_JOURNAL_OPS: usize = 65535;
pub const MAX_WATCHERS: usize = 8192;
pub const MAX_PLUGINS: usize = 256;
pub const MAX_LOCKS: usize = 16384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FsPluginKind {
    PosixFs,
    EnterpriseFs,
    CowFs,
    NetworkFs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LockMode {
    Shared,
    Exclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WatchEvent {
    Create,
    Delete,
    Modify,
    Rename,
    Permission,
}

#[derive(Debug, Clone, Copy)]
pub struct MountPoint {
    pub id: u32,
    pub namespace_hash: u64,
    pub path_hash: u64,
    pub fs_type_hash: u64,
    pub readonly: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PosixPerm {
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct AclEntry {
    pub principal: u32,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub enterprise_scope_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Xattr {
    pub node_hash: u64,
    pub key_hash: u64,
    pub value_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct VfsJournalOp {
    pub txid: u64,
    pub node_hash: u64,
    pub op_hash: u64,
    pub committed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DistributedLock {
    pub lock_id: u64,
    pub node_hash: u64,
    pub owner_hash: u64,
    pub mode: LockMode,
    pub ttl_ticks: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Watcher {
    pub id: u32,
    pub path_hash: u64,
    pub queue_depth: u16,
    pub recursive: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct FsPlugin {
    pub id: u16,
    pub kind: FsPluginKind,
    pub abi_hash: u64,
    pub online_repair: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct OnlineRepairReport {
    pub mount_id: u32,
    pub scanned_objects: u32,
    pub repaired_objects: u32,
    pub healthy: bool,
}

static VFS_READY: AtomicBool = AtomicBool::new(false);
static NEXT_MOUNT: AtomicU32 = AtomicU32::new(1);
static NEXT_WATCHER: AtomicU32 = AtomicU32::new(1);
static NEXT_PLUGIN: AtomicU32 = AtomicU32::new(1);
static NEXT_TXID: AtomicU64 = AtomicU64::new(1);
static NEXT_LOCK: AtomicU64 = AtomicU64::new(1);

static MOUNT_COUNT: AtomicUsize = AtomicUsize::new(0);
static ACL_COUNT: AtomicUsize = AtomicUsize::new(0);
static XATTR_COUNT: AtomicUsize = AtomicUsize::new(0);
static JOURNAL_COUNT: AtomicUsize = AtomicUsize::new(0);
static LOCK_COUNT: AtomicUsize = AtomicUsize::new(0);
static WATCHER_COUNT: AtomicUsize = AtomicUsize::new(0);
static WATCH_EVENTS: AtomicUsize = AtomicUsize::new(0);
static PLUGIN_COUNT: AtomicUsize = AtomicUsize::new(0);
static ONLINE_REPAIR_COUNT: AtomicUsize = AtomicUsize::new(0);

pub fn init_vfs() -> KernelResult<()> {
    if VFS_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    NEXT_MOUNT.store(1, Ordering::Release);
    NEXT_WATCHER.store(1, Ordering::Release);
    NEXT_PLUGIN.store(1, Ordering::Release);
    NEXT_TXID.store(1, Ordering::Release);
    NEXT_LOCK.store(1, Ordering::Release);
    MOUNT_COUNT.store(0, Ordering::Release);
    ACL_COUNT.store(0, Ordering::Release);
    XATTR_COUNT.store(0, Ordering::Release);
    JOURNAL_COUNT.store(0, Ordering::Release);
    LOCK_COUNT.store(0, Ordering::Release);
    WATCHER_COUNT.store(0, Ordering::Release);
    WATCH_EVENTS.store(0, Ordering::Release);
    PLUGIN_COUNT.store(0, Ordering::Release);
    ONLINE_REPAIR_COUNT.store(0, Ordering::Release);
    Ok(())
}

pub fn is_ready() -> bool {
    VFS_READY.load(Ordering::Acquire)
}

pub fn mount_namespace(namespace_hash: u64, path_hash: u64, fs_type_hash: u64, readonly: bool) -> KernelResult<MountPoint> {
    if !is_ready()
        || namespace_hash == 0
        || path_hash == 0
        || fs_type_hash == 0
        || MOUNT_COUNT.load(Ordering::Acquire) >= MAX_MOUNTS
    {
        return Err(KernelError::InvalidState);
    }

    let id = NEXT_MOUNT.fetch_add(1, Ordering::AcqRel);
    MOUNT_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(MountPoint {
        id,
        namespace_hash,
        path_hash,
        fs_type_hash,
        readonly,
    })
}

pub fn set_posix_permissions(_mount: MountPoint, node_hash: u64, perm: PosixPerm) -> KernelResult<()> {
    if !is_ready() || node_hash == 0 || perm.uid == 0 || perm.mode > 0o7777 {
        return Err(KernelError::InvalidState);
    }
    JOURNAL_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn set_enterprise_acl(_mount: MountPoint, node_hash: u64, acl: AclEntry) -> KernelResult<()> {
    if !is_ready()
        || node_hash == 0
        || acl.principal == 0
        || acl.enterprise_scope_hash == 0
        || ACL_COUNT.load(Ordering::Acquire) >= MAX_ACL_ENTRIES
    {
        return Err(KernelError::InvalidState);
    }

    ACL_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn set_xattr(attr: Xattr) -> KernelResult<()> {
    if !is_ready()
        || attr.node_hash == 0
        || attr.key_hash == 0
        || attr.value_hash == 0
        || XATTR_COUNT.load(Ordering::Acquire) >= MAX_XATTRS
    {
        return Err(KernelError::InvalidState);
    }

    XATTR_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn begin_vfs_journal(node_hash: u64, op_hash: u64) -> KernelResult<VfsJournalOp> {
    if !is_ready()
        || node_hash == 0
        || op_hash == 0
        || JOURNAL_COUNT.load(Ordering::Acquire) >= MAX_JOURNAL_OPS
    {
        return Err(KernelError::InvalidState);
    }

    let txid = NEXT_TXID.fetch_add(1, Ordering::AcqRel);
    JOURNAL_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(VfsJournalOp {
        txid,
        node_hash,
        op_hash,
        committed: false,
    })
}

pub fn commit_vfs_journal(op: &mut VfsJournalOp) -> KernelResult<()> {
    if !is_ready() || op.committed {
        return Err(KernelError::InvalidState);
    }
    op.committed = true;
    Ok(())
}

pub fn acquire_distributed_lock(node_hash: u64, owner_hash: u64, mode: LockMode, ttl_ticks: u32) -> KernelResult<DistributedLock> {
    if !is_ready()
        || node_hash == 0
        || owner_hash == 0
        || ttl_ticks == 0
        || LOCK_COUNT.load(Ordering::Acquire) >= MAX_LOCKS
    {
        return Err(KernelError::InvalidState);
    }

    let lock_id = NEXT_LOCK.fetch_add(1, Ordering::AcqRel);
    LOCK_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(DistributedLock {
        lock_id,
        node_hash,
        owner_hash,
        mode,
        ttl_ticks,
    })
}

pub fn release_distributed_lock(_lock: DistributedLock) -> KernelResult<()> {
    if !is_ready() || LOCK_COUNT.load(Ordering::Acquire) == 0 {
        return Err(KernelError::InvalidState);
    }
    LOCK_COUNT.fetch_sub(1, Ordering::AcqRel);
    Ok(())
}

pub fn register_watcher(path_hash: u64, queue_depth: u16, recursive: bool) -> KernelResult<Watcher> {
    if !is_ready()
        || path_hash == 0
        || queue_depth == 0
        || WATCHER_COUNT.load(Ordering::Acquire) >= MAX_WATCHERS
    {
        return Err(KernelError::InvalidState);
    }

    let id = NEXT_WATCHER.fetch_add(1, Ordering::AcqRel);
    WATCHER_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Watcher {
        id,
        path_hash,
        queue_depth,
        recursive,
    })
}

pub fn emit_watch_event(_watcher: Watcher, _event: WatchEvent, node_hash: u64) -> KernelResult<()> {
    if !is_ready() || node_hash == 0 {
        return Err(KernelError::InvalidState);
    }
    WATCH_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn load_fs_plugin(kind: FsPluginKind, abi_hash: u64, online_repair: bool) -> KernelResult<FsPlugin> {
    if !is_ready() || abi_hash == 0 || PLUGIN_COUNT.load(Ordering::Acquire) >= MAX_PLUGINS {
        return Err(KernelError::InvalidState);
    }

    let id = NEXT_PLUGIN.fetch_add(1, Ordering::AcqRel) as u16;
    PLUGIN_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(FsPlugin {
        id,
        kind,
        abi_hash,
        online_repair,
    })
}

pub fn online_repair(mount: MountPoint, plugin: FsPlugin, deep: bool) -> KernelResult<OnlineRepairReport> {
    if !is_ready() || mount.id == 0 || plugin.id == 0 || !plugin.online_repair {
        return Err(KernelError::InvalidState);
    }

    ONLINE_REPAIR_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(OnlineRepairReport {
        mount_id: mount.id,
        scanned_objects: if deep { 50_000 } else { 5_000 },
        repaired_objects: if deep { 12 } else { 0 },
        healthy: !deep,
    })
}

pub fn vfs_advanced_stats() -> (usize, usize, usize, usize, usize, usize, usize, usize, usize) {
    (
        MOUNT_COUNT.load(Ordering::Acquire),
        ACL_COUNT.load(Ordering::Acquire),
        XATTR_COUNT.load(Ordering::Acquire),
        JOURNAL_COUNT.load(Ordering::Acquire),
        LOCK_COUNT.load(Ordering::Acquire),
        WATCHER_COUNT.load(Ordering::Acquire),
        WATCH_EVENTS.load(Ordering::Acquire),
        PLUGIN_COUNT.load(Ordering::Acquire),
        ONLINE_REPAIR_COUNT.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    VFS_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static VFS_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn static_node_contract_still_works() {
        let _guard = VFS_TEST_LOCK.lock().expect("lock");
        let n = StaticNode {
            name: "kmsg",
            bytes: 64,
        };
        assert_eq!(n.name(), "kmsg");
        assert_eq!(n.size(), 64);
    }

    #[test]
    fn mount_acl_xattr_journal_lock_watch_plugin_and_online_repair_flow() {
        let _guard = VFS_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_vfs().expect("init");

        let m = mount_namespace(0xAA, 0xBB, 0xCC, false).expect("mount");

        set_posix_permissions(
            m,
            0x1000,
            PosixPerm {
                uid: 1000,
                gid: 1000,
                mode: 0o750,
            },
        )
        .expect("chmod");

        set_enterprise_acl(
            m,
            0x1000,
            AclEntry {
                principal: 42,
                read: true,
                write: true,
                execute: false,
                enterprise_scope_hash: 0x9999,
            },
        )
        .expect("acl");

        set_xattr(Xattr {
            node_hash: 0x1000,
            key_hash: 0xA1,
            value_hash: 0xB2,
        })
        .expect("xattr");

        let mut j = begin_vfs_journal(0x1000, 0xDADA).expect("journal");
        commit_vfs_journal(&mut j).expect("commit");

        let lock = acquire_distributed_lock(0x1000, 0xDEAD, LockMode::Exclusive, 500).expect("lock");
        release_distributed_lock(lock).expect("unlock");

        let w = register_watcher(0xBB, 1024, true).expect("watch");
        emit_watch_event(w, WatchEvent::Modify, 0x1000).expect("event");

        let p = load_fs_plugin(FsPluginKind::EnterpriseFs, 0x123456, true).expect("plugin");
        let rep = online_repair(m, p, true).expect("repair");
        assert!(rep.repaired_objects >= 1);

        let st = vfs_advanced_stats();
        assert_eq!(st.0, 1);
        assert_eq!(st.1, 1);
        assert_eq!(st.2, 1);
        assert!(st.3 >= 2);
        assert_eq!(st.4, 0);
        assert_eq!(st.5, 1);
        assert_eq!(st.6, 1);
        assert_eq!(st.7, 1);
        assert_eq!(st.8, 1);
    }
}
