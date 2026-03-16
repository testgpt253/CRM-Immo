#!/usr/bin/env bash
set -euo pipefail

VM_NAME="${1:-CRMImmoOS}"
ISO_PATH="${2:-build/vm/crmimmo.iso}"

if ! command -v VBoxManage >/dev/null 2>&1; then
  echo "VBoxManage not found; skipping VirtualBox setup." >&2
  exit 0
fi

if VBoxManage list vms | grep -q "\"$VM_NAME\""; then
  echo "VM $VM_NAME already exists; reusing."
else
  VBoxManage createvm --name "$VM_NAME" --register
fi

VBoxManage modifyvm "$VM_NAME" \
  --memory 1024 \
  --cpus 2 \
  --firmware efi \
  --uart1 0x3F8 4 \
  --uartmode1 file "${VM_NAME}-serial.log"

if ! VBoxManage showvminfo "$VM_NAME" | grep -q 'Storage Controller Name (0): *SATA'; then
  VBoxManage storagectl "$VM_NAME" --name "SATA" --add sata --controller IntelAhci
fi

if [ -f "$ISO_PATH" ]; then
  VBoxManage storageattach "$VM_NAME" \
    --storagectl "SATA" \
    --port 0 --device 0 \
    --type dvddrive --medium "$ISO_PATH"
else
  echo "ISO not found at $ISO_PATH; VM created without ISO attachment." >&2
fi

echo "VirtualBox VM ready: $VM_NAME"
