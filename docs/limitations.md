# Limitations

This file states what VESTARA does **not** do or guarantee. It is part of
the deliverable, not a disclaimer added at the end. Entries are added as the
design solidifies; nothing here may be removed without an ADR.

## Write protection

- Evidence Device Protection is a **software control inside a kernel we build
  ourselves**. It is **not** a validated or certified hardware write blocker
  (in the sense of NIST CFTT testing), and it is not equivalent to one.
- It only protects while the VESTARA kernel is running. It cannot protect a
  device that was connected to another system before or after.
- Protection is applied after the kernel has detected the device. The window
  between detection and designation, and what can write during it, is
  analysed in `docs/kernel-evidence-protection.md` (to be written).
- Paths that bypass the block layer (for example SCSI generic or NVMe
  passthrough commands, or firmware-level behaviour of the device itself,
  such as SSD wear-levelling and TRIM handling inside the drive) are covered
  in the threat model. Anything the patch does not close is listed there.

## Legal standing

- VESTARA makes **no claim of legal admissibility** for evidence acquired with
  it. Hashes, signed custody journals and reports support integrity checking.
  They are not legal certification.
- The Ed25519 keys that sign custody checkpoints are generated per case on the
  examiner's machine. Their trustworthiness depends on how the examiner
  protects them.

## Collection scope

- A USB-booted VESTARA examines the target's disks **offline**. It cannot
  collect running processes, network connections or memory from that target.
  Those require the separate live-host collector, run against a target that
  is still running (see [ADR 0005](adr/0005-live-and-offline-collection-are-separate.md)).
- Live collection over SSH runs commands on a possibly compromised host. A
  rootkit can make those commands lie. Live results are marked as such in the
  report.

## Reproducibility

- Inputs are pinned (snapshot.debian.org date, kernel source version and
  hashes, `SOURCE_DATE_EPOCH`) and output hashes are recorded. Bit-for-bit
  identical ISOs across builds are a stretch goal, **not** a promise.

## Boot

- The VESTARA kernel is not signed by Debian, so the ISO boots with
  **Secure Boot disabled**.
