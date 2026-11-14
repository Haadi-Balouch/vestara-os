# 0001. Debian 13 "trixie" for the build VM and the ISO

- Status: Accepted
- Date: 2026-11-14

## Context

VESTARA is a recompiled Debian live system. The build host and the target
release can differ, but `live-build`, `debootstrap` and the kernel packaging
tools behave most predictably when the host runs the same release as the
image it builds. Debian 12 "bookworm" would mean kernel 6.1 and older
tooling. Kali (already installed on the developer machine) is a rolling
release, not Debian stable.

## Decision

Use Debian 13 "trixie" (amd64) for both the build VM and the ISO. The
package set of the ISO is pinned to a snapshot.debian.org date, recorded in
`live-build/config/archives/`.

## Consequences

- Kernel 6.12 LTS, Python 3.13 and a current `live-build` are available.
- The build VM is a dedicated, minimal Debian 13 install (no desktop),
  documented in [`docs/build-environment.md`](../build-environment.md).
- Kali is not used for building.
