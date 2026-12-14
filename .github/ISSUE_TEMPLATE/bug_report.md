---
name: Bug report
about: Report a bug in keelscaled, keel, keel-derper, or OpenWrt packaging
title: "[bug] "
labels: bug
---

## Environment

- **Keelscale version (`keel version` / `keelscaled --version`)**:
- **Architecture & OS / Firmware** (e.g. Debian 12 x86_64, OpenWrt 25.12 aarch64):
- **Mode** (kernel TUN vs `--userspace-networking`):
- **Control server** (e.g. Tailscale SaaS, Headscale v0.29.x):

## Observed Behavior

Describe clearly what happened and any errors from `journalctl -u keelscaled` / `logread` or `keel status --json`.

## Expected Behavior

Describe what you expected to happen.

## Steps to Reproduce

1. ...
2. ...

## Sanitized Configuration / Logs

Please redact auth keys, node keys, personal hostnames, and public IP addresses before posting.
