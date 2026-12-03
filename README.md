# SailProxy

SailProxy is a native Sailfish Silica client for the Mihomo proxy core, integrated with the system ConnMan VPN stack for transparent, system-wide VPN on Sailfish OS 5.2.0 (AArch64).

## What this repository contains

- `app/` — Sailfish Qt/C++ and QML application source, the ConnMan VPN provider plugin, and the privileged VPN helper components.
- `packaging/` — RPM specification and license files.
- `rpm/` — the released ARM64 RPM package.

## Design highlights

- The Mihomo core runs as a dedicated unprivileged account with an empty capability set.
- Transparent VPN traffic is handled by ConnMan's TUN device and dedicated-UID policy routing. The main routing table is never rewritten by SailProxy.
- Fail-closed IPv4/IPv6 rules prevent leaks if the core exits.
- A D-Bus control service performs Polkit-authorized, caller-verified connect/disconnect/status operations; the GUI stays inside its Sailjail sandbox.
- The physical uplink's reverse-path setting is scoped to the interface and restored on disconnect or abnormal exit.
- DNS hijacking is handled inside the TUN stack with encrypted DoH and a separate bootstrap resolver, avoiding resolution loops.
- No VPN connection starts at boot; no system ACLs, privileged groups, or extra core capabilities are granted.

## Release artifact

`rpm/harbour-sailproxy-0.6.0-8.aarch64.rpm`

SHA-256: `6d53d4fbe4b946ed67bb35cbef77fb0473d8e35563b64042eeb89017f1e9ec68`

## License

GPL-3.0-or-later and MIT. See `COPYING`, `Mihomo-LICENSE`, and `SOURCE-NOTICE.md`.
