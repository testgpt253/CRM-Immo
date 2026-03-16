use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicUsize, Ordering};

const PAGE_SIZE: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub struct MemoryLayout {
    total_ram: usize,
}

impl MemoryLayout {
    pub const fn new(total_ram: usize) -> Self {
        Self { total_ram }
    }

    pub const fn page_count(&self) -> usize {
        self.total_ram / PAGE_SIZE
    }
}

static TOTAL_PAGES: AtomicUsize = AtomicUsize::new(0);
static USED_PAGES: AtomicUsize = AtomicUsize::new(0);

pub fn init(layout: MemoryLayout) -> KernelResult<()> {
    let pages = layout.page_count();
    if pages == 0 {
        return Err(KernelError::OutOfMemory);
    }

    TOTAL_PAGES.store(pages, Ordering::Release);
    USED_PAGES.store(1, Ordering::Release);
    Ok(())
}

pub fn alloc_pages(count: usize) -> KernelResult<usize> {
    let total = TOTAL_PAGES.load(Ordering::Acquire);
    let mut current = USED_PAGES.load(Ordering::Acquire);

    loop {
        if current.saturating_add(count) > total {
            return Err(KernelError::OutOfMemory);
        }
        match USED_PAGES.compare_exchange_weak(
            current,
            current + count,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Ok(current),
            Err(next) => current = next,
        }
    }
}

pub fn free_pages(count: usize) {
    USED_PAGES.fetch_sub(count, Ordering::AcqRel);
}

pub fn stats() -> (usize, usize) {
    (
        TOTAL_PAGES.load(Ordering::Acquire),
        USED_PAGES.load(Ordering::Acquire),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_then_free() {
        init(MemoryLayout::new(16 * 4096)).expect("init");
        let before = stats();
        let _ = alloc_pages(2).expect("alloc");
        free_pages(2);
        let after = stats();
        assert_eq!(before.0, after.0);
    }
}
