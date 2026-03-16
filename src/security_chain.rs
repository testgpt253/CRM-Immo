use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_MEASUREMENTS: usize = 4096;
pub const MAX_REVOKED_KEYS: usize = 1024;
pub const MAX_AUDIT_EVENTS: usize = 16384;
pub const MAX_PKI_KEYS: usize = 4096;
pub const MAX_REMOTE_AUDIT_BATCH: usize = 4096;
pub const MAX_SBOM_COMPONENTS: usize = 32768;
pub const MAX_FLEET_ATTESTATIONS: usize = 65535;
pub const MAX_CERT_ARTIFACTS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SecureBootMode {
    Off,
    Audit,
    Enforced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SignatureAlgo {
    Ed25519,
    EcdsaP256,
    Rsa3072,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HardeningLevel {
    Baseline,
    Strong,
    Max,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PkiKeyRole {
    Root,
    Intermediate,
    Signing,
    Attestation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ComplianceFramework {
    CommonCriteria,
    Fips140_3,
    Iso27001,
    Soc2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyId(pub u64);

#[derive(Debug, Clone, Copy)]
pub struct SecurityPolicy {
    pub secure_boot: SecureBootMode,
    pub signature_algo: SignatureAlgo,
    pub hardening: HardeningLevel,
    pub require_reproducible_build: bool,
    pub require_attestation: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Measurement {
    pub id: MeasurementId,
    pub component_hash: u64,
    pub pcr_slot: u8,
    pub critical: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ArtifactSignature {
    pub key: KeyId,
    pub artifact_hash: u64,
    pub signature_hash: u64,
    pub algo: SignatureAlgo,
}

#[derive(Debug, Clone, Copy)]
pub struct TpmAttestationKey {
    pub key: KeyId,
    pub cert_hash: u64,
    pub active: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct TpmQuote {
    pub nonce: u64,
    pub pcr_digest: u64,
    pub ak: KeyId,
    pub quote_sig_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct CrossSystemProof {
    pub source_system: u64,
    pub target_system: u64,
    pub attestation_hash: u64,
    pub verifier_hash: u64,
    pub third_party_audit_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct AttestationReport {
    pub quote_hash: u64,
    pub nonce: u64,
    pub measured_components: u32,
    pub compliant: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PkiKeyRecord {
    pub key: KeyId,
    pub role: PkiKeyRole,
    pub generation: u32,
    pub hsm_backed: bool,
    pub kms_backed: bool,
    pub revoked: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PkiGovernanceEvent {
    pub rca_hash: u64,
    pub incident_hash: u64,
    pub drill_hash: u64,
    pub region_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct AuditEvent {
    pub code: u16,
    pub severity: AuditSeverity,
    pub data: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct RemoteAuditReceipt {
    pub batch_id: u64,
    pub events: u32,
    pub chain_hash: u64,
    pub siem_sink_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SupplyChainManifest {
    pub build_hash: u64,
    pub provenance_hash: u64,
    pub sbom_hash: u64,
    pub component_count: u32,
    pub reproducible_verified: bool,
    pub signed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct CertificationArtifact {
    pub framework: ComplianceFramework,
    pub artifact_hash: u64,
    pub auditor_hash: u64,
    pub pipeline_hash: u64,
    pub issued_epoch: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct AssuranceReport {
    pub fuzz_cases: u64,
    pub pentest_findings_open: u32,
    pub bug_bounty_open: u32,
    pub slo_patch_hours: u16,
    pub healthy: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct RedPurpleMetrics {
    pub red_team_campaigns: u32,
    pub purple_team_exercises: u32,
    pub mttp_minutes: u32,
    pub mttr_minutes: u32,
    pub production_compliant: bool,
}

static SECURITY_CHAIN_READY: AtomicBool = AtomicBool::new(false);
static NEXT_MEASUREMENT: AtomicU32 = AtomicU32::new(1);
static POLICY_HARDENING: AtomicU32 = AtomicU32::new(HardeningLevel::Baseline as u32);
static MEASUREMENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static REVOKED_KEY_COUNT: AtomicUsize = AtomicUsize::new(0);
static AUDIT_EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static COMPLIANCE_FAILURES: AtomicUsize = AtomicUsize::new(0);
static LAST_QUOTE_HASH: AtomicU64 = AtomicU64::new(0);

static NEXT_KEY_ID: AtomicU64 = AtomicU64::new(1);
static PKI_KEY_COUNT: AtomicUsize = AtomicUsize::new(0);
static PKI_ROTATIONS: AtomicUsize = AtomicUsize::new(0);
static DISTRIBUTED_REVOCATIONS: AtomicUsize = AtomicUsize::new(0);
static TPM_AK_COUNT: AtomicUsize = AtomicUsize::new(0);
static TPM_QUOTE_VERIFIED: AtomicUsize = AtomicUsize::new(0);
static MEASURED_BOOT_STAGES: AtomicUsize = AtomicUsize::new(0);
static REMOTE_AUDIT_BATCHES: AtomicUsize = AtomicUsize::new(0);
static REMOTE_AUDIT_CHAIN_HASH: AtomicU64 = AtomicU64::new(0);
static SUPPLY_CHAIN_VERIFIED: AtomicUsize = AtomicUsize::new(0);
static ASSURANCE_RUNS: AtomicUsize = AtomicUsize::new(0);

static CROSS_SYSTEM_PROOFS: AtomicUsize = AtomicUsize::new(0);
static FLEET_ATTESTATIONS: AtomicUsize = AtomicUsize::new(0);
static THIRD_PARTY_AUDITS: AtomicUsize = AtomicUsize::new(0);
static PKI_GOV_EVENTS: AtomicUsize = AtomicUsize::new(0);
static CERT_ARTIFACTS: AtomicUsize = AtomicUsize::new(0);
static RED_PURPLE_RUNS: AtomicUsize = AtomicUsize::new(0);
static MTTR_MINUTES: AtomicU64 = AtomicU64::new(0);
static MTTP_MINUTES: AtomicU64 = AtomicU64::new(0);

pub fn init_security_chain(policy: SecurityPolicy) -> KernelResult<()> {
    if SECURITY_CHAIN_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    NEXT_MEASUREMENT.store(1, Ordering::Release);
    POLICY_HARDENING.store(policy.hardening as u32, Ordering::Release);
    MEASUREMENT_COUNT.store(0, Ordering::Release);
    REVOKED_KEY_COUNT.store(0, Ordering::Release);
    AUDIT_EVENT_COUNT.store(0, Ordering::Release);
    COMPLIANCE_FAILURES.store(0, Ordering::Release);
    LAST_QUOTE_HASH.store(0, Ordering::Release);

    NEXT_KEY_ID.store(1, Ordering::Release);
    PKI_KEY_COUNT.store(0, Ordering::Release);
    PKI_ROTATIONS.store(0, Ordering::Release);
    DISTRIBUTED_REVOCATIONS.store(0, Ordering::Release);
    TPM_AK_COUNT.store(0, Ordering::Release);
    TPM_QUOTE_VERIFIED.store(0, Ordering::Release);
    MEASURED_BOOT_STAGES.store(0, Ordering::Release);
    REMOTE_AUDIT_BATCHES.store(0, Ordering::Release);
    REMOTE_AUDIT_CHAIN_HASH.store(0, Ordering::Release);
    SUPPLY_CHAIN_VERIFIED.store(0, Ordering::Release);
    ASSURANCE_RUNS.store(0, Ordering::Release);

    CROSS_SYSTEM_PROOFS.store(0, Ordering::Release);
    FLEET_ATTESTATIONS.store(0, Ordering::Release);
    THIRD_PARTY_AUDITS.store(0, Ordering::Release);
    PKI_GOV_EVENTS.store(0, Ordering::Release);
    CERT_ARTIFACTS.store(0, Ordering::Release);
    RED_PURPLE_RUNS.store(0, Ordering::Release);
    MTTR_MINUTES.store(0, Ordering::Release);
    MTTP_MINUTES.store(0, Ordering::Release);
    Ok(())
}

pub fn policy_2026_max() -> SecurityPolicy {
    SecurityPolicy {
        secure_boot: SecureBootMode::Enforced,
        signature_algo: SignatureAlgo::Ed25519,
        hardening: HardeningLevel::Max,
        require_reproducible_build: true,
        require_attestation: true,
    }
}

pub fn extend_measurement(component_hash: u64, pcr_slot: u8, critical: bool) -> KernelResult<Measurement> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || component_hash == 0
        || pcr_slot > 23
        || MEASUREMENT_COUNT.load(Ordering::Acquire) >= MAX_MEASUREMENTS
    {
        return Err(KernelError::InvalidState);
    }

    let id = MeasurementId(NEXT_MEASUREMENT.fetch_add(1, Ordering::AcqRel));
    MEASUREMENT_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Measurement {
        id,
        component_hash,
        pcr_slot,
        critical,
    })
}

pub fn tpm_register_ak(cert_hash: u64) -> KernelResult<TpmAttestationKey> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire) || cert_hash == 0 || TPM_AK_COUNT.load(Ordering::Acquire) >= MAX_PKI_KEYS {
        return Err(KernelError::InvalidState);
    }

    let key = KeyId(NEXT_KEY_ID.fetch_add(1, Ordering::AcqRel));
    TPM_AK_COUNT.fetch_add(1, Ordering::AcqRel);
    PKI_KEY_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(TpmAttestationKey {
        key,
        cert_hash,
        active: true,
    })
}

pub fn tpm_quote(nonce: u64, ak: TpmAttestationKey, pcr_digest: u64) -> KernelResult<TpmQuote> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire) || nonce == 0 || pcr_digest == 0 || !ak.active {
        return Err(KernelError::InvalidState);
    }

    Ok(TpmQuote {
        nonce,
        pcr_digest,
        ak: ak.key,
        quote_sig_hash: nonce.rotate_left(9) ^ pcr_digest ^ ak.cert_hash,
    })
}

pub fn verify_tpm_quote(quote: TpmQuote, expected_nonce: u64, expected_pcr_digest: u64) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire) || expected_nonce == 0 || expected_pcr_digest == 0 {
        return Err(KernelError::InvalidState);
    }

    if quote.nonce != expected_nonce || quote.pcr_digest != expected_pcr_digest || quote.quote_sig_hash == 0 {
        COMPLIANCE_FAILURES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    TPM_QUOTE_VERIFIED.fetch_add(1, Ordering::AcqRel);
    LAST_QUOTE_HASH.store(quote.quote_sig_hash, Ordering::Release);
    Ok(())
}

pub fn cross_system_attest(proof: CrossSystemProof) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || proof.source_system == 0
        || proof.target_system == 0
        || proof.attestation_hash == 0
        || proof.verifier_hash == 0
        || proof.third_party_audit_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    if FLEET_ATTESTATIONS.load(Ordering::Acquire) >= MAX_FLEET_ATTESTATIONS {
        return Err(KernelError::OutOfMemory);
    }

    CROSS_SYSTEM_PROOFS.fetch_add(1, Ordering::AcqRel);
    FLEET_ATTESTATIONS.fetch_add(1, Ordering::AcqRel);
    THIRD_PARTY_AUDITS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn measured_boot_stage(stage_hash: u64, stage_index: u8) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire) || stage_hash == 0 || stage_index > 31 {
        return Err(KernelError::InvalidState);
    }

    extend_measurement(stage_hash, stage_index % 24, true)?;
    MEASURED_BOOT_STAGES.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn pki_issue_key(role: PkiKeyRole, generation: u32, hsm_backed: bool, kms_backed: bool) -> KernelResult<PkiKeyRecord> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || generation == 0
        || (!hsm_backed && !kms_backed)
        || PKI_KEY_COUNT.load(Ordering::Acquire) >= MAX_PKI_KEYS
    {
        return Err(KernelError::InvalidState);
    }

    let key = KeyId(NEXT_KEY_ID.fetch_add(1, Ordering::AcqRel));
    PKI_KEY_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(PkiKeyRecord {
        key,
        role,
        generation,
        hsm_backed,
        kms_backed,
        revoked: false,
    })
}

pub fn pki_rotate_key(old: PkiKeyRecord, next_generation: u32) -> KernelResult<PkiKeyRecord> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire) || old.revoked || next_generation <= old.generation {
        return Err(KernelError::InvalidState);
    }
    PKI_ROTATIONS.fetch_add(1, Ordering::AcqRel);
    pki_issue_key(old.role, next_generation, old.hsm_backed, old.kms_backed)
}

pub fn pki_revoke_distributed(mut key: PkiKeyRecord, crl_hash: u64) -> KernelResult<PkiKeyRecord> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || key.key.0 == 0
        || key.revoked
        || crl_hash == 0
        || REVOKED_KEY_COUNT.load(Ordering::Acquire) >= MAX_REVOKED_KEYS
    {
        return Err(KernelError::InvalidState);
    }

    key.revoked = true;
    REVOKED_KEY_COUNT.fetch_add(1, Ordering::AcqRel);
    DISTRIBUTED_REVOCATIONS.fetch_add(1, Ordering::AcqRel);
    Ok(key)
}

pub fn pki_governance_event(event: PkiGovernanceEvent) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || event.rca_hash == 0
        || event.incident_hash == 0
        || event.drill_hash == 0
        || event.region_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    PKI_GOV_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn verify_signature(sig: ArtifactSignature) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || sig.artifact_hash == 0
        || sig.signature_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    if sig.algo as u8 != SignatureAlgo::Ed25519 as u8
        && POLICY_HARDENING.load(Ordering::Acquire) >= HardeningLevel::Strong as u32
    {
        COMPLIANCE_FAILURES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    Ok(())
}

pub fn revoke_key(key: KeyId) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || key.0 == 0
        || REVOKED_KEY_COUNT.load(Ordering::Acquire) >= MAX_REVOKED_KEYS
    {
        return Err(KernelError::InvalidState);
    }

    REVOKED_KEY_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn generate_attestation(nonce: u64) -> KernelResult<AttestationReport> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || nonce == 0
    {
        return Err(KernelError::InvalidState);
    }

    let measured = MEASUREMENT_COUNT.load(Ordering::Acquire) as u32;
    let quote = nonce.rotate_left(17) ^ measured as u64 ^ POLICY_HARDENING.load(Ordering::Acquire) as u64;
    LAST_QUOTE_HASH.store(quote, Ordering::Release);

    let compliant = COMPLIANCE_FAILURES.load(Ordering::Acquire) == 0;
    Ok(AttestationReport {
        quote_hash: quote,
        nonce,
        measured_components: measured,
        compliant,
    })
}

pub fn audit(event: AuditEvent) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || event.code == 0
        || AUDIT_EVENT_COUNT.load(Ordering::Acquire) >= MAX_AUDIT_EVENTS
    {
        return Err(KernelError::InvalidState);
    }

    if event.severity == AuditSeverity::Critical {
        COMPLIANCE_FAILURES.fetch_add(1, Ordering::AcqRel);
    }

    AUDIT_EVENT_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn audit_remote_append(events: u32, siem_sink_hash: u64) -> KernelResult<RemoteAuditReceipt> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || events == 0
        || events as usize > MAX_REMOTE_AUDIT_BATCH
        || siem_sink_hash == 0
    {
        return Err(KernelError::InvalidState);
    }

    let batch = REMOTE_AUDIT_BATCHES.fetch_add(1, Ordering::AcqRel) as u64 + 1;
    let prev = REMOTE_AUDIT_CHAIN_HASH.load(Ordering::Acquire);
    let chain = prev.rotate_left(7) ^ batch ^ events as u64 ^ siem_sink_hash;
    REMOTE_AUDIT_CHAIN_HASH.store(chain, Ordering::Release);

    Ok(RemoteAuditReceipt {
        batch_id: batch,
        events,
        chain_hash: chain,
        siem_sink_hash,
    })
}

pub fn verify_supply_chain(manifest: SupplyChainManifest) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || manifest.build_hash == 0
        || manifest.provenance_hash == 0
        || manifest.sbom_hash == 0
        || manifest.component_count == 0
        || manifest.component_count as usize > MAX_SBOM_COMPONENTS
        || !manifest.reproducible_verified
        || !manifest.signed
    {
        COMPLIANCE_FAILURES.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::InvalidState);
    }

    SUPPLY_CHAIN_VERIFIED.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn register_certification_artifact(artifact: CertificationArtifact) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || artifact.artifact_hash == 0
        || artifact.auditor_hash == 0
        || artifact.pipeline_hash == 0
        || artifact.issued_epoch == 0
        || CERT_ARTIFACTS.load(Ordering::Acquire) >= MAX_CERT_ARTIFACTS
    {
        return Err(KernelError::InvalidState);
    }

    CERT_ARTIFACTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn continuous_assurance(report: AssuranceReport) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || report.fuzz_cases == 0
        || report.slo_patch_hours == 0
    {
        return Err(KernelError::InvalidState);
    }

    let healthy = report.pentest_findings_open == 0
        && report.bug_bounty_open <= 5
        && report.slo_patch_hours <= 72;

    ASSURANCE_RUNS.fetch_add(1, Ordering::AcqRel);
    if !healthy || !report.healthy {
        COMPLIANCE_FAILURES.fetch_add(1, Ordering::AcqRel);
    }

    Ok(())
}

pub fn red_purple_ops(metrics: RedPurpleMetrics) -> KernelResult<()> {
    if !SECURITY_CHAIN_READY.load(Ordering::Acquire)
        || metrics.red_team_campaigns == 0
        || metrics.purple_team_exercises == 0
        || metrics.mttp_minutes == 0
        || metrics.mttr_minutes == 0
    {
        return Err(KernelError::InvalidState);
    }

    RED_PURPLE_RUNS.fetch_add(1, Ordering::AcqRel);
    MTTP_MINUTES.fetch_add(metrics.mttp_minutes as u64, Ordering::AcqRel);
    MTTR_MINUTES.fetch_add(metrics.mttr_minutes as u64, Ordering::AcqRel);

    if !metrics.production_compliant || metrics.mttr_minutes > 1440 || metrics.mttp_minutes > 720 {
        COMPLIANCE_FAILURES.fetch_add(1, Ordering::AcqRel);
    }

    Ok(())
}

pub fn security_chain_stats() -> (usize, usize, usize, usize, u64) {
    (
        MEASUREMENT_COUNT.load(Ordering::Acquire),
        REVOKED_KEY_COUNT.load(Ordering::Acquire),
        AUDIT_EVENT_COUNT.load(Ordering::Acquire),
        COMPLIANCE_FAILURES.load(Ordering::Acquire),
        LAST_QUOTE_HASH.load(Ordering::Acquire),
    )
}

pub fn security_chain_advanced_stats() -> (usize, usize, usize, usize, usize, usize, usize, u64, usize, usize, usize, usize, usize, usize, usize, u64, u64) {
    (
        PKI_KEY_COUNT.load(Ordering::Acquire),
        PKI_ROTATIONS.load(Ordering::Acquire),
        DISTRIBUTED_REVOCATIONS.load(Ordering::Acquire),
        TPM_AK_COUNT.load(Ordering::Acquire),
        TPM_QUOTE_VERIFIED.load(Ordering::Acquire),
        MEASURED_BOOT_STAGES.load(Ordering::Acquire),
        REMOTE_AUDIT_BATCHES.load(Ordering::Acquire),
        REMOTE_AUDIT_CHAIN_HASH.load(Ordering::Acquire),
        SUPPLY_CHAIN_VERIFIED.load(Ordering::Acquire),
        ASSURANCE_RUNS.load(Ordering::Acquire),
        CROSS_SYSTEM_PROOFS.load(Ordering::Acquire),
        FLEET_ATTESTATIONS.load(Ordering::Acquire),
        THIRD_PARTY_AUDITS.load(Ordering::Acquire),
        PKI_GOV_EVENTS.load(Ordering::Acquire),
        CERT_ARTIFACTS.load(Ordering::Acquire),
        MTTP_MINUTES.load(Ordering::Acquire),
        MTTR_MINUTES.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    SECURITY_CHAIN_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static SECURITY_CHAIN_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn full_chain_measure_sign_attest_flow() {
        let _guard = SECURITY_CHAIN_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_security_chain(policy_2026_max()).expect("init");

        let _m = extend_measurement(0xAAAA_BBBB_CCCC_DDDD, 7, true).expect("measure");

        verify_signature(ArtifactSignature {
            key: KeyId(1),
            artifact_hash: 0x1111,
            signature_hash: 0x2222,
            algo: SignatureAlgo::Ed25519,
        })
        .expect("sig");

        revoke_key(KeyId(99)).expect("revoke");
        audit(AuditEvent {
            code: 10,
            severity: AuditSeverity::Info,
            data: 0,
        })
        .expect("audit");

        let att = generate_attestation(0xDEAD_BEEF).expect("attest");
        assert!(att.compliant);
        assert_eq!(att.measured_components, 1);
    }

    #[test]
    fn strong_policy_rejects_weak_algo() {
        let _guard = SECURITY_CHAIN_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_security_chain(policy_2026_max()).expect("init");

        let res = verify_signature(ArtifactSignature {
            key: KeyId(1),
            artifact_hash: 0x1111,
            signature_hash: 0x2222,
            algo: SignatureAlgo::Rsa3072,
        });
        assert!(res.is_err());
    }

    #[test]
    fn continuous_certifiable_security_operations_flow() {
        let _guard = SECURITY_CHAIN_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_security_chain(policy_2026_max()).expect("init");

        measured_boot_stage(0x1111, 0).expect("mb0");
        measured_boot_stage(0x2222, 1).expect("mb1");

        let ak = tpm_register_ak(0xCAFE).expect("ak");
        let q = tpm_quote(0xABCD, ak, 0x123456).expect("quote");
        verify_tpm_quote(q, 0xABCD, 0x123456).expect("verify");

        cross_system_attest(CrossSystemProof {
            source_system: 0x1,
            target_system: 0x2,
            attestation_hash: 0x3,
            verifier_hash: 0x4,
            third_party_audit_hash: 0x5,
        })
        .expect("cross");

        let sign = pki_issue_key(PkiKeyRole::Signing, 1, true, true).expect("sign");
        let sign2 = pki_rotate_key(sign, 2).expect("rotate");
        let _revoked = pki_revoke_distributed(sign2, 0xBEEF).expect("revoke");
        pki_governance_event(PkiGovernanceEvent {
            rca_hash: 0x10,
            incident_hash: 0x20,
            drill_hash: 0x30,
            region_hash: 0x40,
        })
        .expect("gov");

        audit_remote_append(100, 0xDDDD).expect("remote");

        verify_supply_chain(SupplyChainManifest {
            build_hash: 0x1,
            provenance_hash: 0x2,
            sbom_hash: 0x3,
            component_count: 1024,
            reproducible_verified: true,
            signed: true,
        })
        .expect("supply");

        register_certification_artifact(CertificationArtifact {
            framework: ComplianceFramework::Iso27001,
            artifact_hash: 0x100,
            auditor_hash: 0x200,
            pipeline_hash: 0x300,
            issued_epoch: 202601,
        })
        .expect("cert");

        continuous_assurance(AssuranceReport {
            fuzz_cases: 10_000_000,
            pentest_findings_open: 0,
            bug_bounty_open: 2,
            slo_patch_hours: 24,
            healthy: true,
        })
        .expect("assurance");

        red_purple_ops(RedPurpleMetrics {
            red_team_campaigns: 4,
            purple_team_exercises: 6,
            mttp_minutes: 120,
            mttr_minutes: 240,
            production_compliant: true,
        })
        .expect("redpurple");

        let adv = security_chain_advanced_stats();
        assert!(adv.0 >= 2);
        assert!(adv.1 >= 1);
        assert!(adv.2 >= 1);
        assert!(adv.3 >= 1);
        assert!(adv.4 >= 1);
        assert!(adv.5 >= 2);
        assert!(adv.6 >= 1);
        assert!(adv.8 >= 1);
        assert!(adv.9 >= 1);
        assert!(adv.10 >= 1);
        assert!(adv.11 >= 1);
        assert!(adv.12 >= 1);
        assert!(adv.13 >= 1);
        assert!(adv.14 >= 1);
        assert!(adv.15 >= 120);
        assert!(adv.16 >= 240);
    }
}
