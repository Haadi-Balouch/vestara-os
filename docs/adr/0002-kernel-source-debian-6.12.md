# 0002. Debian's 6.12 LTS kernel source, pinned, built with `make bindeb-pkg`

- Status: Accepted
- Date: 2026-11-14

## Context

CLO-2 asks for a recompiled open-source OS. The kernel has to be built from
source with our own configuration and a small source patch (Evidence Device
Protection). The options were Debian's kernel source package or a vanilla
kernel.org 6.12.y tree.

## Decision

- Start from Debian's own `linux` source package for trixie (6.12 LTS),
  pinned to one exact Debian version. The version and the SHA-256 of the
  `.dsc` and tarballs are recorded in [`kernel/VERSION`](../../kernel/VERSION).
- Start from Debian's shipped config for amd64 and apply only our documented
  config fragment (`kernel/config/vestara.fragment`), where every line has a
  comment that gives the reason for it.
- Apply our patches from `kernel/patches/series` in order.
- Build with the upstream `make bindeb-pkg` target, with
  `LOCALVERSION=-vestara`, giving versioned `linux-image-6.12.x-vestara`
  packages. We do not use Debian's full `debian/rules` flavour machinery:
  it builds many flavours and takes far longer than our needs justify.

## Consequences

- Firmware and userspace expectations match Debian's, because the base
  config and patches are Debian's.
- Moving to a newer 6.12.y means bumping `kernel/VERSION`, rebuilding and
  re-running the kernel tests. The patch must be kept small enough to
  rebase easily.
- Debug info is disabled in the fragment to keep the build tree around 8 GB
  and the build time acceptable on a 4-vCPU VM.
- The ISO cannot use Secure Boot with Debian's signed shim chain for our
  kernel, because our kernel is not signed by Debian. The test VM and the
  physical demo boot with Secure Boot **off**. Self-signing with a
  machine owner key (MOK) is possible future work, not a goal.
