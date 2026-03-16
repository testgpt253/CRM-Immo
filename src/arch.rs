use core::sync::atomic::{AtomicU64, Ordering};

pub mod x86_64;

static CPU_FEATURE_BITMAP: AtomicU64 = AtomicU64::new(0);

pub const FEAT_NX: u64 = 1 << 0;
pub const FEAT_SMEP: u64 = 1 << 1;
pub const FEAT_SMAP: u64 = 1 << 2;
pub const FEAT_KPTI: u64 = 1 << 3;
pub const FEAT_UMIP: u64 = 1 << 4;
pub const FEAT_FSGSBASE: u64 = 1 << 5;

pub fn init_cpu_features() {
    let hardened_set = FEAT_NX | FEAT_SMEP | FEAT_SMAP | FEAT_KPTI | FEAT_UMIP | FEAT_FSGSBASE;
    CPU_FEATURE_BITMAP.store(hardened_set, Ordering::Release);
}

pub fn has_feature(bit: u64) -> bool {
    CPU_FEATURE_BITMAP.load(Ordering::Acquire) & bit != 0
}
