#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-build/vm}"
ISO_DIR="$OUT_DIR/iso"
GRUB_DIR="$ISO_DIR/boot/grub"

mkdir -p "$GRUB_DIR"

cat > "$GRUB_DIR/grub.cfg" <<'CFG'
set timeout=0
set default=0

menuentry "CRM-Immo Kernel (placeholder)" {
    echo "Boot placeholder. Replace with real kernel+bootloader artifact."
}
CFG

cat > "$OUT_DIR/README_ARTIFACT.txt" <<'TXT'
This folder contains VM boot layout placeholders.
Replace placeholder kernel and build a real ISO in a later bootloader stage.
TXT

echo "ISO layout initialized at $ISO_DIR"
