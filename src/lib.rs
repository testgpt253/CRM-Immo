#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(clippy::all)]

pub mod appcompat;
pub mod arch;
pub mod boot;
pub mod devx;
pub mod drivers;
pub mod graphics;
pub mod ipc;
pub mod memory;
pub mod network;
pub mod platform_cert;
pub mod process;
pub mod product;
pub mod security;
pub mod security_chain;
pub mod sre;
pub mod storage;
pub mod syscall;
pub mod userland;
pub mod vfs;
pub mod vm;
pub mod vm_lab;

use core::sync::atomic::{AtomicBool, Ordering};

static KERNEL_READY: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    AlreadyInitialized,
    OutOfMemory,
    InvalidCapability,
    InvalidState,
}

pub type KernelResult<T> = Result<T, KernelError>;

#[derive(Debug, Clone, Copy)]
pub struct KernelConfig {
    pub cpu_count: usize,
    pub ram_bytes: usize,
    pub quantum_ticks: u32,
}

impl KernelConfig {
    pub const fn hardened_default() -> Self {
        Self {
            cpu_count: 1,
            ram_bytes: 512 * 1024 * 1024,
            quantum_ticks: 4,
        }
    }
}

pub fn init(config: KernelConfig) -> KernelResult<()> {
    if KERNEL_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::AlreadyInitialized);
    }

    arch::init_cpu_features();
    memory::init(memory::MemoryLayout::new(config.ram_bytes))?;
    security::init_policy()?;
    drivers::init_driver_core()?;
    drivers::enforce_iommu()?;
    vm::init_vm()?;
    ipc::init_ipc()?;
    network::init_network()?;
    storage::init_storage()?;
    graphics::init_graphics(graphics::Framebuffer {
        base: 0xE000_0000,
        width: 1024,
        height: 768,
        stride: 1024,
        format: graphics::PixelFormat::Bgra8888,
    })?;
    appcompat::init_appcompat()?;
    security_chain::init_security_chain(security_chain::policy_2026_max())?;
    product::init_product_plane()?;
    process::init_scheduler(config.quantum_ticks)?;
    userland::init_userland_plane()?;
    sre::init_sre_control_plane()?;
    platform_cert::init_platform_cert_program()?;
    devx::init_devx_plane()?;
    vm_lab::init_vm_lab()?;
    vfs::init_vfs()?;

    Ok(())
}

pub fn init_from_boot_handoff(
    handoff: &boot::BootHandoff,
    cpus: &[boot::CpuInfo],
    quantum_ticks: u32,
) -> KernelResult<boot::BootSummary> {
    if KERNEL_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::AlreadyInitialized);
    }
    boot::complete_kernel_boot(handoff, cpus, quantum_ticks)
}

pub fn is_ready() -> bool {
    KERNEL_READY.load(Ordering::Acquire)
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_sane() {
        let c = KernelConfig::hardened_default();
        assert!(c.quantum_ticks > 0);
        assert!(c.ram_bytes >= 128 * 1024 * 1024);
    }
}
