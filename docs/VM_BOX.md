# Tester CRM-Immo sur VM (VirtualBox + QEMU)

> État actuel: ce dépôt reste un socle `no_std`. Cette procédure prépare **tout le pipeline de test VM** (profil VM, artefacts, smoke), et permet un dry-run robuste en attendant l'image bootable finale.

## 1) Pré-requis
- Rust toolchain
- `cargo`
- (optionnel) `qemu-system-x86_64`
- (optionnel) `VBoxManage`

## 2) Vérification du socle
```bash
cargo test
```

## 3) Générer la structure d'ISO de test
```bash
bash scripts/vm/generate_iso_layout.sh build/vm
```

Cela produit:
- `build/vm/iso/boot/grub/grub.cfg`
- `build/vm/README_ARTIFACT.txt`

## 4) Smoke-run QEMU (si QEMU installé)
```bash
bash scripts/vm/run_qemu_smoke.sh build/vm/kernel.bin
```

## 5) Préparer et lancer VirtualBox (si VBoxManage installé)
```bash
bash scripts/vm/create_vbox_vm.sh CRMImmoOS build/vm/crmimmo.iso
```

Le script configure:
- firmware EFI,
- RAM/CPU de base,
- port série pour logs,
- attachement de l'ISO.

## 6) Commandes utiles
- Vérifier scripts:
```bash
bash -n scripts/vm/*.sh
```

## 7) Notes
- Les scripts sont volontairement stricts (`set -euo pipefail`) pour CI.
- Le module Rust `vm_lab` (dans `src/vm_lab.rs`) modélise la qualification VM: profils, validation d'artefacts boot, smoke-runs boot->login, et statistiques.
