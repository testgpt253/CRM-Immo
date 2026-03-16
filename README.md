# CRM-Immo Kernel Core (Rust, sans dépendances)

Ce dépôt contient un **socle de noyau** en Rust `no_std`, orienté sécurité, rapidité et légèreté.

## Boot, arch, pilotes, VM, IPC, réseau, stockage, graphisme, compatibilité
- Boot séquencé (UEFI/ACPI/interruptions/SMP) et couche x86_64 contractuelle.
- Noyau pilote minimal avec modèle device/driver, garde IOMMU et validation IRQ.
- Gestion mémoire virtuelle avec espaces d'adressage ASID, mappings/protections et compteur de shootdowns TLB.
- IPC avancée avec endpoints/canaux/messages/partage mémoire/wait-signal.
- Réseau avec interfaces, sockets, firewall minimal et files TX/RX protégées.
- Stockage avec devices blocs, volumes, file I/O et journalisation transactionnelle.
- Graphisme avec framebuffer, surfaces/fenêtres, swapchain et présentation.
- Compatibilité applicative avec manifests ABI, profils runtime, couches de compat et politique de lancement.

## Boot/CPU bas niveau renforcé (phase critique)
- Exécution arch bas niveau x86_64 ajoutée dans `arch::x86_64` :
  - chargement réel des tables (`lgdt/lidt`) si mode hardware activé,
  - durcissement CR4 (SMEP/SMAP/UMIP),
  - initialisation LAPIC via MMIO,
  - émission d'IPI SIPI pour bring-up AP,
  - télémétrie early boot (loads APIC/SIPI/hardening).
- Pipeline boot durci dans `boot` :
  - plus de fallback permissif dans le chemin critique SMP,
  - validation ACPI renforcée (révision + checksums),
  - mode recovery explicite,
  - télémétrie firmware et comptage des chemins d'échec.

## VM production-grade renforcée (phase critique)
- Tables de pages multi-niveaux simulées pour x86_64 (mode 4 niveaux / 5 niveaux) avec root table par espace d'adressage.
- Gestion des fautes de page étendue :
  - lazy allocation / demand paging (`FaultCause::NotPresent`),
  - copy-on-write effectif (`FaultCause::Cow`) avec changement de protections,
  - comptage des fautes majeures et événements COW.
- Shootdown TLB inter-cœurs contractuel renforcé : compteur shootdown + synchronisation IPI.
- Huge pages (`2M`, `1G`) avec validation d'alignement stricte.
- Politique NUMA/KASLR/split user-kernel configurable au boot VM (`VmTuning`).
- Pression mémoire et disponibilité : reclaim, compaction, détection OOM imminente et compteur OOM-kill.

## Chaîne sécurité certifiable & hardening à grande échelle (socle 2026)
- `security_chain` : politique secure-boot/hardening, mesures, signatures, révocation, attestation, audit.


## 6) Qualité industrielle / fiabilité SRE
Le socle inclut désormais un plan outillé pour la fiabilité opérationnelle:
- **Tests d'intégration système (boot -> login)** via un scénario complet en `tests/system_sre.rs`.
- **Chaos / fault-injection** via enregistrement déterministe d'échecs compatibilité (hardware/driver/firmware) et rejet canary.
- **Stress/soak tests** avec boucles longues SLO dans `sre` pour valider le comportement sous charge continue.
- **Perf regression gates** avec baseline boot/login et seuil max de régression (%), bloquant le release train si dépassement.
- **Compat matrix élargie** via `CompatibilityTarget` (hardware + driver + firmware) et compteurs d'échecs.
- **Release train canary/rings + rollback fleet-wide** via `advance_release_ring` et `orchestrate_fleet_rollback`.
- **SLA/SLO outillés** via `SloTargets` + `SloSample` et suivi des breaches dans le statut de release.

Le module `sre` expose ces primitives pour automatiser la promotion de version, la sécurité de déploiement et la gouvernance de rollback.


## 7) Écosystème matériel & certification plateforme
Le socle ajoute maintenant un programme de **compat-lab WHQL-like** et de **qualification OEM/ODM**:
- module `platform_cert` pour piloter une matrice large machine/firmware/GPU/NIC/storage/dock.
- validation explicite des cycles **sleep/resume**, **hotplug**, et transitions d'états d'alimentation.
- enregistrement des régressions drivers sous stress GPU/NIC/storage.
- qualification OEM/ODM par paliers (`Lab`, `OemPreload`, `OemProduction`) avec règles de certification.
- statut consolidé de certification (passes/failures matrice, variantes firmware, volumes OEM/ODM, plateformes certifiées).

Ce socle outille le programme de qualification plateforme et prépare une montée en charge vers une matrice matérielle très étendue.


## 8) DX développeur / adoption
Le socle inclut désormais un plan DX structuré autour d'un module `devx`:
- **SDK finalisé** via `SdkRelease` (stable/beta/nightly, versionnement sémantique).
- **Docs API stables versionnées** via `StableApiDoc` (surface API, schéma, exemples, tag version).
- **Debug/profiling utilisateur** via `DebugTool` + `ProfilingSession` (debugger, profiler, symbolization).
- **Pipeline packaging public** via `PublicPackage` avec exigence reproductible.
- **Policy signature/review** via `ReviewAndSignaturePolicy` (signatures, reviewers minimum, checks CI requis).
- **Portail développeur** via `PortalEvent` pour suivre usage docs, comptes et clés API.

Ces primitives couvrent le socle d'adoption développeur grand public, avec gouvernance et métriques intégrées (`devx_status`).


## 9) Test OS sur VM box (VirtualBox / QEMU)
Un kit de test VM est fourni pour accélérer la validation:
- documentation: `docs/VM_BOX.md`
- scripts: `scripts/vm/generate_iso_layout.sh`, `scripts/vm/run_qemu_smoke.sh`, `scripts/vm/create_vbox_vm.sh`
- instrumentation noyau: module `vm_lab` (profils VM, validation artefacts, smoke-runs)

Commandes rapides:
```bash
cargo test
bash scripts/vm/generate_iso_layout.sh build/vm
bash scripts/vm/run_qemu_smoke.sh build/vm/kernel.bin
bash scripts/vm/create_vbox_vm.sh CRMImmoOS build/vm/crmimmo.iso
```

## Important
Le projet reste un socle. Il manque encore une chaîne complète production : bootloader/firmware réel multi-plateforme, handlers ASM complets, TPM réel (AK/quote), PKI opérationnelle, journal d'audit immuable distant, MAC/LSM exhaustive, et certification outillée de bout en bout.

## Build
```bash
cargo test
cargo check
```
