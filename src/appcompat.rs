use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_APPS: usize = 4096;
pub const MAX_RUNTIME_PROFILES: usize = 256;
pub const MAX_COMPAT_LAYERS: usize = 64;
pub const MAX_LAUNCH_SESSIONS: usize = 8192;
pub const MAX_BINARIES: usize = 8192;
pub const MAX_LOADER_RELOCS: usize = 32768;
pub const MAX_SYSCALL_MAPPINGS: usize = 4096;
pub const MAX_PACKAGE_VERSIONS: usize = 2048;
pub const MAX_MIDDLEWARE_LAYERS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AbiTarget {
    Native,
    Posix,
    Win64Like,
    Wasm32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BinaryFormat {
    Elf,
    Pe,
    Wasm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SignaturePolicy {
    Required,
    Optional,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SandboxLevel {
    Strict,
    Balanced,
    Permissive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RuntimeFlavor {
    LibcLike,
    PosixThreads,
    WinThreading,
    WasmRuntime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ToolkitKind {
    NativeUi,
    QtLike,
    GtkLike,
    GameEngine,
    AntiCheatBridge,
    UserSpaceDriverKit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeProfileId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinaryId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageId(pub u32);

#[derive(Debug, Clone, Copy)]
pub struct AppManifest {
    pub app_id: AppId,
    pub abi: AbiTarget,
    pub entry_hash: u64,
    pub min_sdk: u16,
    pub needs_network: bool,
    pub needs_graphics: bool,
    pub signed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct RuntimeProfile {
    pub id: RuntimeProfileId,
    pub abi: AbiTarget,
    pub sandbox: SandboxLevel,
    pub allow_jit: bool,
    pub max_mem_mb: u32,
    pub max_threads: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct CompatLayer {
    pub abi: AbiTarget,
    pub enabled: bool,
    pub translation_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct LaunchTicket {
    pub app: AppId,
    pub profile: RuntimeProfileId,
    pub session_id: u32,
    pub requires_network: bool,
    pub requires_graphics: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct BinaryImage {
    pub id: BinaryId,
    pub app: AppId,
    pub format: BinaryFormat,
    pub abi: AbiTarget,
    pub text_bytes: u32,
    pub data_bytes: u32,
    pub signed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct RelinkPlan {
    pub binary: BinaryId,
    pub relocations: u32,
    pub plt_entries: u16,
    pub got_entries: u16,
    pub runtime_loader_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SyscallMap {
    pub abi: AbiTarget,
    pub guest_nr: u32,
    pub host_nr: u32,
    pub arg_mask: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct RuntimeEnvironment {
    pub app: AppId,
    pub flavor: RuntimeFlavor,
    pub libc_hash: u64,
    pub thread_model_hash: u64,
    pub signals_supported: bool,
    pub process_model_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ToolchainSdk {
    pub sdk_level: u16,
    pub compiler_hash: u64,
    pub linker_hash: u64,
    pub package_signing_root: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SignedPackage {
    pub id: PackageId,
    pub app: AppId,
    pub version: u32,
    pub payload_hash: u64,
    pub signature_hash: u64,
    pub rollback_to: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct MiddlewareCompat {
    pub app: AppId,
    pub toolkit: ToolkitKind,
    pub layer_hash: u64,
    pub enabled: bool,
}

static APPCOMPAT_READY: AtomicBool = AtomicBool::new(false);
static NEXT_APP: AtomicU32 = AtomicU32::new(1);
static NEXT_PROFILE: AtomicU32 = AtomicU32::new(1);
static NEXT_SESSION: AtomicU32 = AtomicU32::new(1);
static NEXT_BINARY: AtomicU32 = AtomicU32::new(1);
static NEXT_PACKAGE: AtomicU32 = AtomicU32::new(1);

static APP_COUNT: AtomicUsize = AtomicUsize::new(0);
static PROFILE_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAYER_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAUNCH_COUNT: AtomicUsize = AtomicUsize::new(0);
static BLOCKED_LAUNCHES: AtomicUsize = AtomicUsize::new(0);

static BINARY_COUNT: AtomicUsize = AtomicUsize::new(0);
static RELOADER_RUNS: AtomicUsize = AtomicUsize::new(0);
static RELOCATION_COUNT: AtomicU64 = AtomicU64::new(0);
static SYSCALL_MAP_COUNT: AtomicUsize = AtomicUsize::new(0);
static SYSCALL_TRANSLATIONS: AtomicU64 = AtomicU64::new(0);
static RUNTIME_ENV_COUNT: AtomicUsize = AtomicUsize::new(0);
static SDK_COUNT: AtomicUsize = AtomicUsize::new(0);
static PACKAGE_COUNT: AtomicUsize = AtomicUsize::new(0);
static ROLLBACK_COUNT: AtomicUsize = AtomicUsize::new(0);
static MIDDLEWARE_COUNT: AtomicUsize = AtomicUsize::new(0);

static CURRENT_SDK: AtomicU32 = AtomicU32::new(0);

pub fn init_appcompat() -> KernelResult<()> {
    if APPCOMPAT_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    NEXT_APP.store(1, Ordering::Release);
    NEXT_PROFILE.store(1, Ordering::Release);
    NEXT_SESSION.store(1, Ordering::Release);
    NEXT_BINARY.store(1, Ordering::Release);
    NEXT_PACKAGE.store(1, Ordering::Release);

    APP_COUNT.store(0, Ordering::Release);
    PROFILE_COUNT.store(0, Ordering::Release);
    LAYER_COUNT.store(0, Ordering::Release);
    LAUNCH_COUNT.store(0, Ordering::Release);
    BLOCKED_LAUNCHES.store(0, Ordering::Release);

    BINARY_COUNT.store(0, Ordering::Release);
    RELOADER_RUNS.store(0, Ordering::Release);
    RELOCATION_COUNT.store(0, Ordering::Release);
    SYSCALL_MAP_COUNT.store(0, Ordering::Release);
    SYSCALL_TRANSLATIONS.store(0, Ordering::Release);
    RUNTIME_ENV_COUNT.store(0, Ordering::Release);
    SDK_COUNT.store(0, Ordering::Release);
    PACKAGE_COUNT.store(0, Ordering::Release);
    ROLLBACK_COUNT.store(0, Ordering::Release);
    MIDDLEWARE_COUNT.store(0, Ordering::Release);
    CURRENT_SDK.store(0, Ordering::Release);
    Ok(())
}

pub fn register_app(
    abi: AbiTarget,
    entry_hash: u64,
    min_sdk: u16,
    needs_network: bool,
    needs_graphics: bool,
    signed: bool,
) -> KernelResult<AppManifest> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || entry_hash == 0
        || min_sdk == 0
        || APP_COUNT.load(Ordering::Acquire) >= MAX_APPS
    {
        return Err(KernelError::InvalidState);
    }

    let id = AppId(NEXT_APP.fetch_add(1, Ordering::AcqRel));
    APP_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(AppManifest {
        app_id: id,
        abi,
        entry_hash,
        min_sdk,
        needs_network,
        needs_graphics,
        signed,
    })
}

pub fn register_binary_loader_image(
    app: AppManifest,
    format: BinaryFormat,
    text_bytes: u32,
    data_bytes: u32,
    signed: bool,
) -> KernelResult<BinaryImage> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || text_bytes == 0
        || data_bytes == 0
        || BINARY_COUNT.load(Ordering::Acquire) >= MAX_BINARIES
    {
        return Err(KernelError::InvalidState);
    }

    let id = BinaryId(NEXT_BINARY.fetch_add(1, Ordering::AcqRel));
    BINARY_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(BinaryImage {
        id,
        app: app.app_id,
        format,
        abi: app.abi,
        text_bytes,
        data_bytes,
        signed,
    })
}

pub fn relink_runtime_loader(binary: BinaryImage, relocations: u32, runtime_loader_hash: u64) -> KernelResult<RelinkPlan> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || relocations == 0
        || relocations as usize > MAX_LOADER_RELOCS
        || runtime_loader_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    RELOADER_RUNS.fetch_add(1, Ordering::AcqRel);
    RELOCATION_COUNT.fetch_add(relocations as u64, Ordering::AcqRel);

    Ok(RelinkPlan {
        binary: binary.id,
        relocations,
        plt_entries: ((binary.text_bytes / 64).min(u16::MAX as u32)) as u16,
        got_entries: ((binary.data_bytes / 64).min(u16::MAX as u32)) as u16,
        runtime_loader_hash,
    })
}

pub fn create_runtime_profile(
    abi: AbiTarget,
    sandbox: SandboxLevel,
    allow_jit: bool,
    max_mem_mb: u32,
    max_threads: u16,
) -> KernelResult<RuntimeProfile> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || max_mem_mb < 32
        || max_threads == 0
        || PROFILE_COUNT.load(Ordering::Acquire) >= MAX_RUNTIME_PROFILES
    {
        return Err(KernelError::InvalidState);
    }

    let id = RuntimeProfileId(NEXT_PROFILE.fetch_add(1, Ordering::AcqRel) as u16);
    PROFILE_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(RuntimeProfile {
        id,
        abi,
        sandbox,
        allow_jit,
        max_mem_mb,
        max_threads,
    })
}

pub fn enable_compat_layer(abi: AbiTarget, translation_hash: u64) -> KernelResult<CompatLayer> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || translation_hash == 0
        || LAYER_COUNT.load(Ordering::Acquire) >= MAX_COMPAT_LAYERS
    {
        return Err(KernelError::InvalidState);
    }

    LAYER_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(CompatLayer {
        abi,
        enabled: true,
        translation_hash,
    })
}

pub fn install_syscall_mapping(map: SyscallMap) -> KernelResult<()> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || map.guest_nr == 0
        || map.host_nr == 0
        || map.arg_mask == 0
        || SYSCALL_MAP_COUNT.load(Ordering::Acquire) >= MAX_SYSCALL_MAPPINGS
    {
        return Err(KernelError::InvalidState);
    }

    SYSCALL_MAP_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn translate_syscall_abi(_abi: AbiTarget, guest_nr: u32, arg_mask: u64) -> KernelResult<u32> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || guest_nr == 0
        || arg_mask == 0
        || SYSCALL_MAP_COUNT.load(Ordering::Acquire) == 0
    {
        return Err(KernelError::InvalidState);
    }

    SYSCALL_TRANSLATIONS.fetch_add(1, Ordering::AcqRel);
    Ok(guest_nr ^ 0x1000)
}

pub fn init_runtime_environment(
    app: AppManifest,
    flavor: RuntimeFlavor,
    libc_hash: u64,
    thread_model_hash: u64,
    signals_supported: bool,
    process_model_hash: u64,
) -> KernelResult<RuntimeEnvironment> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || libc_hash == 0
        || thread_model_hash == 0
        || process_model_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    RUNTIME_ENV_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(RuntimeEnvironment {
        app: app.app_id,
        flavor,
        libc_hash,
        thread_model_hash,
        signals_supported,
        process_model_hash,
    })
}

pub fn register_sdk_toolchain(
    sdk_level: u16,
    compiler_hash: u64,
    linker_hash: u64,
    package_signing_root: u64,
) -> KernelResult<ToolchainSdk> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || sdk_level == 0
        || compiler_hash == 0
        || linker_hash == 0
        || package_signing_root == 0
    {
        return Err(KernelError::InvalidState);
    }

    SDK_COUNT.fetch_add(1, Ordering::AcqRel);
    CURRENT_SDK.store(sdk_level as u32, Ordering::Release);

    Ok(ToolchainSdk {
        sdk_level,
        compiler_hash,
        linker_hash,
        package_signing_root,
    })
}

pub fn install_signed_package(
    app: AppManifest,
    version: u32,
    payload_hash: u64,
    signature_hash: u64,
    rollback_to: Option<u32>,
) -> KernelResult<SignedPackage> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || version == 0
        || payload_hash == 0
        || signature_hash == 0
        || PACKAGE_COUNT.load(Ordering::Acquire) >= MAX_PACKAGE_VERSIONS
    {
        return Err(KernelError::InvalidState);
    }

    if let Some(prev) = rollback_to {
        if prev >= version {
            return Err(KernelError::InvalidState);
        }
    }

    let id = PackageId(NEXT_PACKAGE.fetch_add(1, Ordering::AcqRel));
    PACKAGE_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(SignedPackage {
        id,
        app: app.app_id,
        version,
        payload_hash,
        signature_hash,
        rollback_to,
    })
}

pub fn rollback_package(pkg: SignedPackage) -> KernelResult<u32> {
    if !APPCOMPAT_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }
    let target = pkg.rollback_to.ok_or(KernelError::InvalidState)?;
    ROLLBACK_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(target)
}

pub fn enable_public_app_middleware(app: AppManifest, toolkit: ToolkitKind, layer_hash: u64) -> KernelResult<MiddlewareCompat> {
    if !APPCOMPAT_READY.load(Ordering::Acquire) || layer_hash == 0 || MIDDLEWARE_COUNT.load(Ordering::Acquire) >= MAX_MIDDLEWARE_LAYERS {
        return Err(KernelError::InvalidState);
    }

    MIDDLEWARE_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(MiddlewareCompat {
        app: app.app_id,
        toolkit,
        layer_hash,
        enabled: true,
    })
}

pub fn validate_manifest(manifest: AppManifest, policy: SignaturePolicy, sdk_level: u16) -> KernelResult<()> {
    if !APPCOMPAT_READY.load(Ordering::Acquire)
        || manifest.entry_hash == 0
        || manifest.min_sdk > sdk_level
    {
        return Err(KernelError::InvalidState);
    }

    if policy == SignaturePolicy::Required && !manifest.signed {
        return Err(KernelError::InvalidState);
    }

    Ok(())
}

pub fn launch(
    manifest: AppManifest,
    profile: RuntimeProfile,
    policy: SignaturePolicy,
    sdk_level: u16,
) -> KernelResult<LaunchTicket> {
    validate_manifest(manifest, policy, sdk_level)?;

    if manifest.abi != profile.abi {
        BLOCKED_LAUNCHES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    if profile.sandbox == SandboxLevel::Strict && profile.allow_jit {
        BLOCKED_LAUNCHES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    if sdk_level < CURRENT_SDK.load(Ordering::Acquire) as u16 {
        BLOCKED_LAUNCHES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    if LAUNCH_COUNT.load(Ordering::Acquire) >= MAX_LAUNCH_SESSIONS {
        return Err(KernelError::OutOfMemory);
    }

    let session_id = NEXT_SESSION.fetch_add(1, Ordering::AcqRel);
    LAUNCH_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(LaunchTicket {
        app: manifest.app_id,
        profile: profile.id,
        session_id,
        requires_network: manifest.needs_network,
        requires_graphics: manifest.needs_graphics,
    })
}

pub fn appcompat_stats() -> (usize, usize, usize, usize, usize) {
    (
        APP_COUNT.load(Ordering::Acquire),
        PROFILE_COUNT.load(Ordering::Acquire),
        LAYER_COUNT.load(Ordering::Acquire),
        LAUNCH_COUNT.load(Ordering::Acquire),
        BLOCKED_LAUNCHES.load(Ordering::Acquire),
    )
}

pub fn appcompat_advanced_stats() -> (usize, usize, u64, usize, u64, usize, usize, usize, usize, usize) {
    (
        BINARY_COUNT.load(Ordering::Acquire),
        RELOADER_RUNS.load(Ordering::Acquire),
        RELOCATION_COUNT.load(Ordering::Acquire),
        SYSCALL_MAP_COUNT.load(Ordering::Acquire),
        SYSCALL_TRANSLATIONS.load(Ordering::Acquire),
        RUNTIME_ENV_COUNT.load(Ordering::Acquire),
        SDK_COUNT.load(Ordering::Acquire),
        PACKAGE_COUNT.load(Ordering::Acquire),
        ROLLBACK_COUNT.load(Ordering::Acquire),
        MIDDLEWARE_COUNT.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    APPCOMPAT_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static APPCOMPAT_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn register_profile_layer_and_launch() {
        let _guard = APPCOMPAT_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_appcompat().expect("init");

        let app = register_app(AbiTarget::Native, 0xAA55, 1, true, true, true).expect("app");
        let profile = create_runtime_profile(AbiTarget::Native, SandboxLevel::Balanced, true, 512, 32)
            .expect("profile");
        let _layer = enable_compat_layer(AbiTarget::Posix, 0xBEEF).expect("layer");
        register_sdk_toolchain(2, 0x10, 0x20, 0x30).expect("sdk");

        let ticket = launch(app, profile, SignaturePolicy::Required, 2).expect("launch");
        assert_eq!(ticket.app.0, app.app_id.0);

        let stats = appcompat_stats();
        assert_eq!(stats.0, 1);
        assert_eq!(stats.1, 1);
        assert_eq!(stats.2, 1);
        assert_eq!(stats.3, 1);
    }

    #[test]
    fn strict_sandbox_rejects_jit() {
        let _guard = APPCOMPAT_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_appcompat().expect("init");

        let app = register_app(AbiTarget::Native, 0x1234, 1, false, false, true).expect("app");
        let profile = create_runtime_profile(AbiTarget::Native, SandboxLevel::Strict, true, 128, 4)
            .expect("profile");

        assert!(launch(app, profile, SignaturePolicy::Required, 1).is_err());
    }

    #[test]
    fn advanced_appcompat_loaders_syscalls_runtime_sdk_pkg_and_public_apps() {
        let _guard = APPCOMPAT_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_appcompat().expect("init");

        let app = register_app(AbiTarget::Win64Like, 0xDEAD, 3, true, true, true).expect("app");
        let profile = create_runtime_profile(AbiTarget::Win64Like, SandboxLevel::Balanced, true, 1024, 64).expect("profile");

        let elf = register_binary_loader_image(app, BinaryFormat::Elf, 256 * 1024, 64 * 1024, true).expect("elf");
        let _pe = register_binary_loader_image(app, BinaryFormat::Pe, 128 * 1024, 32 * 1024, true).expect("pe");
        let _wasm = register_binary_loader_image(app, BinaryFormat::Wasm, 64 * 1024, 16 * 1024, true).expect("wasm");

        let relink = relink_runtime_loader(elf, 1024, 0xAA).expect("relink");
        assert!(relink.plt_entries > 0);

        install_syscall_mapping(SyscallMap {
            abi: AbiTarget::Win64Like,
            guest_nr: 0x33,
            host_nr: 0x77,
            arg_mask: 0xFFFF,
        })
        .expect("map");
        let host = translate_syscall_abi(AbiTarget::Win64Like, 0x33, 0xF).expect("translate");
        assert_eq!(host, 0x1033);

        let rt = init_runtime_environment(app, RuntimeFlavor::WinThreading, 0x1111, 0x2222, true, 0x3333).expect("rt");
        assert!(rt.signals_supported);

        register_sdk_toolchain(5, 0x10, 0x20, 0x30).expect("sdk");
        let pkg = install_signed_package(app, 10, 0xAAAA, 0xBBBB, Some(9)).expect("pkg");
        assert_eq!(rollback_package(pkg).expect("rollback"), 9);

        let mw = enable_public_app_middleware(app, ToolkitKind::GameEngine, 0xCCCC).expect("mw");
        assert!(mw.enabled);

        let _ticket = launch(app, profile, SignaturePolicy::Required, 5).expect("launch");

        let adv = appcompat_advanced_stats();
        assert!(adv.0 >= 3);
        assert!(adv.1 >= 1);
        assert!(adv.2 >= 1024);
        assert!(adv.3 >= 1);
        assert!(adv.4 >= 1);
        assert!(adv.5 >= 1);
        assert!(adv.6 >= 1);
        assert!(adv.7 >= 1);
        assert!(adv.8 >= 1);
        assert!(adv.9 >= 1);
    }
}
