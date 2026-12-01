# DNS Switcher Implementation Plan

> **For agentic workers:** Implement each task and run its targeted verification before proceeding.

**Goal:** Build a Linux system-tray app that toggles and switches saved NetworkManager DNS profiles.

**Architecture:** Keep local profile storage, resolver probing and the NetworkManager transaction separate from the tray UI. The UI starts bounded background operations and always offers an explicit router-DNS action.

**Tech stack:** C++ with installed Qt 6 Widgets and Network, pkg-config and Make. Use the supported local NetworkManager and systemd-resolved interfaces. Adjust implementation details if verified local behavior requires it.

**Spec:** [Approved design](../specs/2026-12-01-dns-switcher-design.md)

## Global constraints

Keep the running user connection and system config untouched during development and tests. Do not edit Ryoku files, globally change privileges, install packages or publish. Distinguish the selected NetworkManager connection UUID from an active VPN and report VPN controlling system DNS when appropriate.

## Review focus

Prevent stale interface/UUID operations, avoid mixed TLS/plain policy within a single link, and preserve the original IPv4/IPv6 values on failed changes. Verify against live OS state on the selected link rather than a remembered profile name. Cover partial failures and loss of DNS after an apparently successful apply. Avoid multiple concurrent transactions, repeated failover loops, and unauthenticated TLS.

## Task 1. Profiles and DNS probes

- [ ] Add profile model and atomic per-user storage. Validate display names, server IPs and TLS certificate names. Test ordering, corrupt input and round trip.
- [ ] Implement bounded actual DNS queries over UDP/TCP as appropriate and authenticated TLS. Use loopback fixtures for successful and invalid/timeout cases. Show sampled reachability for the individual servers without conflating it with ChatGPT reachability.

## Task 2. DNS transactions

- [ ] Discover the target physical Ethernet or Wi-Fi profile and read relevant live and saved state. Expose router mode and custom DNS operations through NetworkManager. Auto-detect the regular connection while allowing deliberate selection where needed.
- [ ] Implement preflight, apply, actual system resolver verification and restoration. Prefer a native timed checkpoint or another demonstrable fail-safe. Exercise failed probes, failed apply/reapply, rollback and router restoration with isolated tests. Simulate VPN override and stale devices. Clearly report limitations of verification.
- [ ] Add opt-in failover while the tray runs. Check consecutive failures, ordered recovery, router fallback and no concurrent transactions. Start with it disabled.

## Task 3. Tray and delivery

- [ ] Build tray menu and profile editor with current status, router action, manual switching, server checks and failover setting. Avoid blocking the UI during probes. Show authorization and failures clearly.
- [ ] Add build instructions, a user-level application launcher or equivalent desktop integration and uninstall instructions. Build and smoke-test the UI and tray path if the session supports it. Run the entire test suite. Commit source and provide a ready-to-run build or documented build command and concrete evidence.
