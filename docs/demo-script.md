# VESTARA OS — Live Evaluation & Lab Demonstration Script

`SPDX-License-Identifier: GPL-3.0-or-later`

This step-by-step script runs the complete **CLO-2 Operating Systems Lab** demonstration inside VESTARA OS (`6.12.117-vestara`). Every command is deterministic, offline-capable, and takes under 5 minutes end-to-end.

---

## Part 1: Verify the Recompiled Custom Kernel (`6.12.117-vestara`)

```bash
uname -a
cat /proc/version
grep -E "CONFIG_LOCALVERSION|CONFIG_SECURITY_LOCKDOWN_LSM" /boot/config-$(uname -r)
```

Expected output shows `6.12.117-vestara` and the custom kernel build metadata.

---

## Part 2: Prove Kernel-Enforced Evidence Device Protection

Run the automated kernel write-protection test suite (which attaches a loopback disk, locks `/sys/block/loopX/vestara_protected = 1`, and runs `ro_bypass_tester` as `root`):

```bash
sudo make kernel-test
```

What this demonstrates live:
1. Writing `1` to `/sys/block/loopX/vestara_protected` latches `GD_EVIDENCE_PROTECTED` and forces read-only state (`ro = 1`).
2. `ro_bypass_tester` (running as `root` with `CAP_SYS_ADMIN`) attempts `ioctl(fd, BLKROSET, &zero)` — **blocked by the kernel with `EPERM`**.
3. `ro_bypass_tester` attempts `BLKDISCARD` and `BLKZEROOUT` — **blocked with `EPERM`**.
4. Root attempts `echo 0 > /sys/block/loopX/vestara_protected` — **blocked with `EPERM`**.
5. Root attempts `dd if=/dev/zero of=/dev/loopX bs=4096 count=1` — **blocked**.
6. Kernel audit log (`dmesg | grep VESTARA-EVIDENCE-PROTECT`) records every blocked attempt with PID and process name (`comm=ro_bypass_teste`).
7. Before-and-after SHA-256 of the evidence image is bit-for-bit identical.

---

## Part 3: Verify-Protection-or-Abort Gate & Dual-Hash Acquisition

```bash
# 1. Create a synthetic compromised Linux disk tree and raw ext4 image
python3 testdata/scripts/make-synthetic-compromise.py /tmp/compromised-rootfs --ext4-image /tmp/suspect-disk.img

# 2. Initialize a new signed DFIR case workspace
PYTHONPATH=vestara/src python3 -m vestara.cli.main case init /tmp/demo-case \
    --case-id CASE-2026-LAB \
    --examiner "Abdul Haadi" \
    --title "Compromised Gateway Investigation"

# 3. Acquire the evidence image with dual SHA-256 + BLAKE2b hashing
PYTHONPATH=vestara/src python3 -m vestara.cli.main evidence acquire /tmp/demo-case /tmp/suspect-disk.img \
    --evidence-id EV-DISK-01 \
    --label "Suspect Gateway Root Disk"

# 4. Re-verify image integrity (PASS)
PYTHONPATH=vestara/src python3 -m vestara.cli.main evidence verify /tmp/demo-case EV-DISK-01
```

### Demonstrate Tamper Detection

```bash
cp /tmp/suspect-disk.img /tmp/tampered-disk.img
printf '\x99' | dd of=/tmp/tampered-disk.img bs=1 seek=1024 count=1 conv=notrunc

# Verify against the tampered copy -> exits with code 3 (TAMPERED) and records mismatch in custody journal!
PYTHONPATH=vestara/src python3 -m vestara.cli.main evidence verify /tmp/demo-case EV-DISK-01 --image /tmp/tampered-disk.img || true
```

---

## Part 4: Offline Playbook Execution, MITRE ATT&CK Correlation & Signed Report

```bash
# 1. Run the offline disk triage playbook against the mounted/extracted root tree
PYTHONPATH=vestara/src python3 -m vestara.cli.main playbook run-offline \
    /tmp/demo-case \
    vestara/playbooks/disk-image-offline.yaml \
    /tmp/compromised-rootfs

# 2. Run the UTC timeline & MITRE ATT&CK correlation engine
PYTHONPATH=vestara/src python3 -m vestara.cli.main correlate /tmp/demo-case

# 3. Export the self-contained HTML report and Ed25519-signed manifest bundle
PYTHONPATH=vestara/src python3 -m vestara.cli.main report /tmp/demo-case /tmp/demo-report

# 4. Verify the hash-linked custody chain and signed manifest offline
PYTHONPATH=vestara/src python3 -m vestara.cli.main custody verify /tmp/demo-case
PYTHONPATH=vestara/src python3 -m vestara.cli.main manifest verify /tmp/demo-report/manifest.json
```

To view the interactive dashboard locally on `http://127.0.0.1:8484`:

```bash
PYTHONPATH=vestara/src python3 -m vestara.cli.main dashboard /tmp/demo-case --port 8484
```
