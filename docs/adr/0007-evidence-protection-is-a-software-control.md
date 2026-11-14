# 0007. Evidence Device Protection is a software control

- Status: Accepted (the design itself is still pending)
- Date: 2026-11-14

## Context

Linux already offers `blockdev --setro` / the `BLKROSET` ioctl, but root can
reverse it, so a plain read-only flag adds little. The goal is a small kernel
patch that makes a device designated as evidence impossible to switch back to
read-write for the rest of the session, and that logs every attempt.

## Decision

1. Before any patch is written, investigate the block-device interfaces of the
   pinned 6.12 source and record the findings in
   `docs/kernel-evidence-protection.md`. The investigation covers at least:
   `BLKROSET`/`set_disk_ro` and partition coverage, the
   `bio_check_ro` behaviour, SCSI generic (`SG_IO`, `/dev/sg*`), NVMe
   passthrough, device-mapper/md stacking, journal replay on mount, and sysfs.
   It also reviews prior art, in particular Maxim Suhanov's Linux write-blocker
   patch, and positions our patch against it.
2. Keep the patch minimal and maintainable. Every bypass path the patch does
   not close is listed in the threat model.
3. The Evidence Engine must verify protection before acquiring and must
   **abort if protection cannot be established**.
4. All documentation says plainly: **this is a software control in a kernel
   we build. It is not equivalent to a validated hardware write blocker.**
   We make no claim of legal admissibility.

## Consequences

The patch design is reviewed with the project owner before implementation.
