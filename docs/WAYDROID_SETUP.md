# Waydroid Integration Guide

CellGuard's web UI is designed to run on your Linux host and be viewed seamlessly inside **Waydroid** over the `waydroid0` bridge network.

## Prerequisites Verified on Kali Linux

- **Wayland display server:** Required by Waydroid (verified `XDG_SESSION_TYPE=wayland`, `WAYLAND_DISPLAY=wayland-0`).
- **Kernel binder module:** `binder_linux` ships in-tree on modern Kali kernels (e.g., `/lib/modules/7.2.15+kali-amd64/kernel/drivers/android/binder_linux.ko.xz`); modern Waydroid uses `memfd` instead of `ashmem_linux`.
- **Interactive `sudo`:** Loading `binder_linux`, installing `waydroid`, and initializing Android images require root privileges.

## Quick Setup

Run the included interactive script from your terminal:

```bash
./setup_waydroid.sh
```

What [`setup_waydroid.sh`](../setup_waydroid.sh) does:
1. Loads `binder_linux` with `devices=binder,hwbinder,vndbinder`.
2. Installs the `waydroid` package via `apt-get` if missing.
3. Initializes the `VANILLA` Android system image (`sudo waydroid init -s VANILLA`).
4. Enables and starts `waydroid-container`.
5. Starts the Waydroid user session, detects your `waydroid0` IPv4 bridge address (typically `192.168.240.1`), and prints the exact CellGuard launch commands.

## Opening CellGuard Inside Waydroid

1. Start CellGuard bound **only** to the `waydroid0` bridge interface (never `0.0.0.0` on public Wi-Fi):
   ```bash
   python3 cellguard.py --serve --bind 192.168.240.1 --port 8787 --scan-once --scan-every 30
   ```
2. Launch the dashboard directly inside Waydroid's browser:
   ```bash
   waydroid app intent android.intent.action.VIEW http://192.168.240.1:8787/
   ```

![Waydroid Mobile Responsive Layout](screenshots/09-waydroid-mobile.png)

## Honest Waydroid Capabilities & Limits

- **Works:**
  - Viewing the full responsive CellGuard Cyber Operations Center inside Waydroid.
  - Sharing the dongle's cellular internet connection (when a SIM is in service) via Linux routing over `waydroid0`.
- **Does Not Work Natively:**
  - Waydroid runs Android in an LXC container sharing the Linux kernel with **no hardware cellular RIL or `/dev/diag` passthrough**.
  - Android apps that expect direct baseband/Qualcomm DIAG access (such as SnoopSnitch, Network Signal Guru, or CellMapper) will not see the USB dongle as a phone radio inside Waydroid.
  - Keeping collection on Linux (`cellguard.py`) and viewing telemetry inside Waydroid over HTTP avoids fragile mock-RIL hacks while preserving full functionality.
