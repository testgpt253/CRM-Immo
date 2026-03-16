use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub const MAX_API_DOC_VERSIONS: usize = 4096;
pub const MAX_PUBLIC_PACKAGES: usize = 131_072;
pub const MAX_REVIEW_EVENTS: usize = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SdkChannel {
    Stable,
    Beta,
    Nightly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DebugTool {
    UserspaceDebugger,
    Profiler,
    CrashInspector,
    TraceVisualizer,
}

#[derive(Debug, Clone, Copy)]
pub struct SdkRelease {
    pub sdk_hash: u64,
    pub cli_hash: u64,
    pub runtime_hash: u64,
    pub channel: SdkChannel,
    pub semver_major: u16,
    pub semver_minor: u16,
    pub semver_patch: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct StableApiDoc {
    pub api_surface_hash: u64,
    pub markdown_bundle_hash: u64,
    pub schema_hash: u64,
    pub examples_hash: u64,
    pub version_tag_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ProfilingSession {
    pub app_hash: u64,
    pub profile_hash: u64,
    pub samples: u32,
    pub flamegraph_hash: u64,
    pub symbolized: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PublicPackage {
    pub package_hash: u64,
    pub manifest_hash: u64,
    pub artifact_hash: u64,
    pub registry_hash: u64,
    pub reproducible: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ReviewAndSignaturePolicy {
    pub commit_sig_required: bool,
    pub min_reviewers: u8,
    pub required_checks: u8,
    pub policy_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PortalEvent {
    pub page_hash: u64,
    pub account_hash: u64,
    pub api_key_hash: u64,
    pub docs_search_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct DevxStatus {
    pub sdk_releases: usize,
    pub stable_api_docs: usize,
    pub debug_tools_enabled: usize,
    pub profiling_sessions: usize,
    pub public_packages: usize,
    pub signed_merges: usize,
    pub review_rejections: usize,
    pub portal_events: usize,
    pub policy_enforcements: usize,
}

static DEVX_READY: AtomicBool = AtomicBool::new(false);
static SDK_RELEASES: AtomicUsize = AtomicUsize::new(0);
static STABLE_API_DOCS: AtomicUsize = AtomicUsize::new(0);
static DEBUG_TOOLS_ENABLED: AtomicUsize = AtomicUsize::new(0);
static PROFILING_SESSIONS: AtomicUsize = AtomicUsize::new(0);
static PUBLIC_PACKAGES: AtomicUsize = AtomicUsize::new(0);
static SIGNED_MERGES: AtomicUsize = AtomicUsize::new(0);
static REVIEW_REJECTIONS: AtomicUsize = AtomicUsize::new(0);
static PORTAL_EVENTS: AtomicUsize = AtomicUsize::new(0);
static POLICY_ENFORCEMENTS: AtomicUsize = AtomicUsize::new(0);
static LAST_POLICY_HASH: AtomicU64 = AtomicU64::new(0);

pub fn init_devx_plane() -> KernelResult<()> {
    if DEVX_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    SDK_RELEASES.store(0, Ordering::Release);
    STABLE_API_DOCS.store(0, Ordering::Release);
    DEBUG_TOOLS_ENABLED.store(0, Ordering::Release);
    PROFILING_SESSIONS.store(0, Ordering::Release);
    PUBLIC_PACKAGES.store(0, Ordering::Release);
    SIGNED_MERGES.store(0, Ordering::Release);
    REVIEW_REJECTIONS.store(0, Ordering::Release);
    PORTAL_EVENTS.store(0, Ordering::Release);
    POLICY_ENFORCEMENTS.store(0, Ordering::Release);
    LAST_POLICY_HASH.store(0, Ordering::Release);
    Ok(())
}

pub fn publish_sdk_release(release: SdkRelease) -> KernelResult<()> {
    if !DEVX_READY.load(Ordering::Acquire)
        || release.sdk_hash == 0
        || release.cli_hash == 0
        || release.runtime_hash == 0
        || release.semver_major == 0
    {
        return Err(KernelError::InvalidState);
    }

    if release.channel == SdkChannel::Stable
        && release.semver_minor == 0
        && release.semver_patch == 0
    {
        POLICY_ENFORCEMENTS.fetch_add(1, Ordering::AcqRel);
    }

    SDK_RELEASES.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn publish_stable_api_docs(doc: StableApiDoc) -> KernelResult<()> {
    if !DEVX_READY.load(Ordering::Acquire)
        || doc.api_surface_hash == 0
        || doc.markdown_bundle_hash == 0
        || doc.schema_hash == 0
        || doc.examples_hash == 0
        || doc.version_tag_hash == 0
        || STABLE_API_DOCS.load(Ordering::Acquire) >= MAX_API_DOC_VERSIONS
    {
        return Err(KernelError::InvalidState);
    }

    STABLE_API_DOCS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn enable_debug_tool(tool: DebugTool, binary_hash: u64) -> KernelResult<()> {
    if !DEVX_READY.load(Ordering::Acquire) || binary_hash == 0 {
        return Err(KernelError::InvalidState);
    }

    if tool == DebugTool::UserspaceDebugger || tool == DebugTool::Profiler {
        POLICY_ENFORCEMENTS.fetch_add(1, Ordering::AcqRel);
    }

    DEBUG_TOOLS_ENABLED.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn record_profiling_session(session: ProfilingSession) -> KernelResult<()> {
    if !DEVX_READY.load(Ordering::Acquire)
        || session.app_hash == 0
        || session.profile_hash == 0
        || session.samples == 0
        || session.flamegraph_hash == 0
        || !session.symbolized
    {
        return Err(KernelError::InvalidState);
    }

    PROFILING_SESSIONS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn publish_public_package(pkg: PublicPackage) -> KernelResult<()> {
    if !DEVX_READY.load(Ordering::Acquire)
        || pkg.package_hash == 0
        || pkg.manifest_hash == 0
        || pkg.artifact_hash == 0
        || pkg.registry_hash == 0
        || !pkg.reproducible
        || PUBLIC_PACKAGES.load(Ordering::Acquire) >= MAX_PUBLIC_PACKAGES
    {
        return Err(KernelError::InvalidState);
    }

    PUBLIC_PACKAGES.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn enforce_signature_review_policy(
    policy: ReviewAndSignaturePolicy,
    signed: bool,
    approvals: u8,
    checks_passed: u8,
) -> KernelResult<()> {
    if !DEVX_READY.load(Ordering::Acquire)
        || policy.min_reviewers == 0
        || policy.required_checks == 0
        || policy.policy_hash == 0
        || REVIEW_REJECTIONS.load(Ordering::Acquire) >= MAX_REVIEW_EVENTS
    {
        return Err(KernelError::InvalidState);
    }

    LAST_POLICY_HASH.store(policy.policy_hash, Ordering::Release);
    POLICY_ENFORCEMENTS.fetch_add(1, Ordering::AcqRel);

    let failed_sig = policy.commit_sig_required && !signed;
    let failed_reviews = approvals < policy.min_reviewers;
    let failed_checks = checks_passed < policy.required_checks;

    if failed_sig || failed_reviews || failed_checks {
        REVIEW_REJECTIONS.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    SIGNED_MERGES.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn register_developer_portal_event(event: PortalEvent) -> KernelResult<()> {
    if !DEVX_READY.load(Ordering::Acquire)
        || event.page_hash == 0
        || event.account_hash == 0
        || event.api_key_hash == 0
        || event.docs_search_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    PORTAL_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn devx_status() -> DevxStatus {
    DevxStatus {
        sdk_releases: SDK_RELEASES.load(Ordering::Acquire),
        stable_api_docs: STABLE_API_DOCS.load(Ordering::Acquire),
        debug_tools_enabled: DEBUG_TOOLS_ENABLED.load(Ordering::Acquire),
        profiling_sessions: PROFILING_SESSIONS.load(Ordering::Acquire),
        public_packages: PUBLIC_PACKAGES.load(Ordering::Acquire),
        signed_merges: SIGNED_MERGES.load(Ordering::Acquire),
        review_rejections: REVIEW_REJECTIONS.load(Ordering::Acquire),
        portal_events: PORTAL_EVENTS.load(Ordering::Acquire),
        policy_enforcements: POLICY_ENFORCEMENTS.load(Ordering::Acquire),
    }
}

#[cfg(test)]
pub fn reset_for_tests() {
    DEVX_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static DEVX_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn sdk_docs_debug_packaging_policy_and_portal_flow() {
        let _guard = DEVX_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_devx_plane().expect("init");

        publish_sdk_release(SdkRelease {
            sdk_hash: 0x10,
            cli_hash: 0x11,
            runtime_hash: 0x12,
            channel: SdkChannel::Stable,
            semver_major: 1,
            semver_minor: 2,
            semver_patch: 3,
        })
        .expect("sdk");

        publish_stable_api_docs(StableApiDoc {
            api_surface_hash: 0x20,
            markdown_bundle_hash: 0x21,
            schema_hash: 0x22,
            examples_hash: 0x23,
            version_tag_hash: 0x24,
        })
        .expect("docs");

        enable_debug_tool(DebugTool::UserspaceDebugger, 0x30).expect("debug");
        enable_debug_tool(DebugTool::Profiler, 0x31).expect("profile tool");

        record_profiling_session(ProfilingSession {
            app_hash: 0x40,
            profile_hash: 0x41,
            samples: 10_000,
            flamegraph_hash: 0x42,
            symbolized: true,
        })
        .expect("profile session");

        publish_public_package(PublicPackage {
            package_hash: 0x50,
            manifest_hash: 0x51,
            artifact_hash: 0x52,
            registry_hash: 0x53,
            reproducible: true,
        })
        .expect("package");

        enforce_signature_review_policy(
            ReviewAndSignaturePolicy {
                commit_sig_required: true,
                min_reviewers: 2,
                required_checks: 3,
                policy_hash: 0x60,
            },
            true,
            2,
            3,
        )
        .expect("policy");

        register_developer_portal_event(PortalEvent {
            page_hash: 0x70,
            account_hash: 0x71,
            api_key_hash: 0x72,
            docs_search_hash: 0x73,
        })
        .expect("portal");

        let st = devx_status();
        assert_eq!(st.sdk_releases, 1);
        assert_eq!(st.stable_api_docs, 1);
        assert_eq!(st.debug_tools_enabled, 2);
        assert_eq!(st.profiling_sessions, 1);
        assert_eq!(st.public_packages, 1);
        assert_eq!(st.signed_merges, 1);
        assert_eq!(st.review_rejections, 0);
        assert_eq!(st.portal_events, 1);
        assert!(st.policy_enforcements >= 3);
    }

    #[test]
    fn policy_rejects_unsigned_or_under_reviewed_changes() {
        let _guard = DEVX_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_devx_plane().expect("init");

        let policy = ReviewAndSignaturePolicy {
            commit_sig_required: true,
            min_reviewers: 2,
            required_checks: 2,
            policy_hash: 0x999,
        };

        assert!(enforce_signature_review_policy(policy, false, 3, 3).is_err());
        assert!(enforce_signature_review_policy(policy, true, 1, 3).is_err());
        assert!(enforce_signature_review_policy(policy, true, 3, 1).is_err());

        let st = devx_status();
        assert_eq!(st.review_rejections, 3);
        assert_eq!(st.signed_merges, 0);
    }
}
