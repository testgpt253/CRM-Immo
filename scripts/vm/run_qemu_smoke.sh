#!/usr/bin/env bash
set -euo pipefail

KERNEL_BIN="${1:-build/vm/kernel.bin}"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "qemu-system-x86_64 not found; skipping smoke run." >&2
  exit 0
fi

if [ ! -f "$KERNEL_BIN" ]; then
  echo "Kernel binary not found at $KERNEL_BIN (placeholder stage)." >&2
  exit 0
fi

qemu-system-x86_64 \
  -machine q35,accel=tcg \
  -m 1024 \
  -smp 2 \
  -serial stdio \
  -display none \
  -kernel "$KERNEL_BIN"
