#!/usr/bin/env bash
set -euo pipefail

# Sets up Waydroid on Kali (Wayland) and opens the CellGuard dashboard inside it.
# Must be run interactively with sudo (this environment does not have passwordless sudo).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DASHBOARD_PORT="${CELLGUARD_PORT:-8787}"

if [[ "${EUID}" -eq 0 ]]; then
  echo "Run this script as your normal user (it invokes sudo only for system steps)." >&2
  exit 1
fi

echo "[1/5] Loading binder_linux kernel module..."
sudo modprobe binder_linux devices=binder,hwbinder,vndbinder

if ! command -v waydroid >/dev/null 2>&1; then
  echo "[2/5] Installing waydroid package..."
  sudo apt-get update
  sudo apt-get install -y waydroid
else
  echo "[2/5] waydroid already installed."
fi

if [[ ! -d /var/lib/waydroid/images ]]; then
  echo "[3/5] Initializing Waydroid (VANILLA image)..."
  sudo waydroid init -s VANILLA
else
  echo "[3/5] Waydroid images already initialized."
fi

echo "[4/5] Starting waydroid-container service..."
sudo systemctl enable --now waydroid-container

echo "[5/5] Starting Waydroid session..."
if ! waydroid status | grep -q "Session:.*RUNNING"; then
  waydroid session start &
  sleep 6
fi

BRIDGE_IP="$(ip -4 addr show dev waydroid0 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 || true)"
if [[ -z "${BRIDGE_IP}" ]]; then
  echo "waydroid0 interface not up yet; default Waydroid host bridge is typically 192.168.240.1."
  BRIDGE_IP="192.168.240.1"
fi

echo ""
echo "Waydroid ready. To view live dongle telemetry inside Waydroid:"
echo "  1. Start CellGuard bound to the Waydroid bridge:"
echo "     python3 ${SCRIPT_DIR}/cellguard.py --serve --bind ${BRIDGE_IP} --port ${DASHBOARD_PORT} --scan-once --scan-every 30"
echo "  2. Open the dashboard in Waydroid's browser:"
echo "     waydroid app intent android.intent.action.VIEW http://${BRIDGE_IP}:${DASHBOARD_PORT}/"
echo ""
echo "Note: Waydroid has no hardware cellular RIL or /dev/diag passthrough."
echo "      Sharing internet over eth1 works via waydroid0, while apps like SnoopSnitch"
echo "      still require a real rooted Qualcomm Android device."
