# Build environment

Everything in VESTARA is built inside one **Debian 13 "trixie" VirtualBox VM**
called `vestara-build`. Windows is only used for editing and for running the
cross-platform pure-Python unit tests. The reasons are recorded in
[ADR 0001](adr/0001-debian-13-trixie.md) and [ADR 0003](adr/0003-monorepo-and-git-sync.md).

```mermaid
flowchart LR
    W["Windows workspace<br/>D:\CODING\Operating Systems\Vestara OS"] -- git push --> G["Private GitHub repo"]
    G -- git pull --> B["vestara-build VM<br/>Debian 13, ~/vestara on ext4"]
    B -- "kernel .debs + vestara-tools .deb + ISO" --> T["vestara-test VM<br/>boots the ISO"]
    B -- "text-only proof/ logs" --> G
```

## Reference host

| Item | Value |
|---|---|
| Laptop | Lenovo IdeaPad 3 15IAU7, i7-1255U (12 threads), 15.7 GB RAM |
| Host OS | Windows 11 25H2 (build 26200) |
| Hypervisor | VirtualBox 7.2.2 |
| VM storage | `D:\VMs` (about 100 GB free at the start) |
| Memory Integrity (HVCI) | **Off** during development, so VirtualBox does not run on top of Hyper-V |

> [!TIP]
> When a VM is running, look at the VirtualBox status bar. A **green turtle**
> icon means VirtualBox is running on top of Hyper-V and builds will be 2–3×
> slower. A blue "V" chip icon means native VT-x. If you see the turtle even
> though Memory Integrity is off, check in an **Administrator** PowerShell:
> `Get-WindowsOptionalFeature -Online | Where-Object FeatureName -match 'Hyper-V|VirtualMachinePlatform|HypervisorPlatform'`.

## 1. Download and verify the Debian installer

1. Open https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/ and download
   `debian-13.<x>.<y>-amd64-netinst.iso` **and** `SHA256SUMS` into the same
   folder, e.g. `D:\ISOs`.
2. Verify the ISO in PowerShell (it must print `True`):
   ```powershell
   cd D:\ISOs
   $iso = Get-Item .\debian-13.*-amd64-netinst.iso
   $expected = ((Select-String -Path .\SHA256SUMS -SimpleMatch $iso.Name).Line -split '\s+')[0]
   (Get-FileHash $iso.FullName -Algorithm SHA256).Hash -eq $expected
   ```

## 2. Create the VM

From the repository root on Windows:

```powershell
powershell -ExecutionPolicy Bypass -File tools\windows\create-build-vm.ps1 -IsoPath D:\ISOs\debian-13.<x>.<y>-amd64-netinst.iso -Start
```

[`create-build-vm.ps1`](../tools/windows/create-build-vm.ps1) creates
`D:\VMs\vestara-build` with 8 GB RAM, 4 vCPUs, BIOS firmware, an 80 GB
dynamically allocated disk with TRIM enabled, and SSH forwarded to
`127.0.0.1:2222`. It stops at the first VBoxManage error.

## 3. Install Debian

Choose **Install** (the text installer is fine), then:

| Installer step | Choose |
|---|---|
| Language / location / keyboard | Your preference. The locale can stay `en_US.UTF-8`. |
| Hostname | `vestara-build` |
| Domain name | leave empty |
| Root password | **leave empty**. The installer then gives your normal user `sudo`. |
| User | your name, e.g. `haadi` |
| Partitioning | Guided, use entire disk → **All files in one partition** |
| Mirror | a nearby country → `deb.debian.org` |
| Software selection | **untick** "Debian desktop environment" and "GNOME"; **tick only** "SSH server" and "standard system utilities" |
| GRUB | install to the primary drive (`/dev/sda`) |

## 4. Connect over SSH and install git

From Windows:

```powershell
ssh -p 2222 haadi@127.0.0.1
```

Inside the VM:

```bash
sudo apt-get update && sudo apt-get install -y git
git config --global user.name  "Abdul Haadi"
git config --global user.email "haadi.baloch.2004@gmail.com"
```

## 5. Clone the repository on native ext4

Never build from a VirtualBox shared folder. Always build in `~/vestara`.

## 6. Bootstrap the build tools (`v0.2.0`)

```bash
cd ~/vestara
bash tools/vm-bootstrap.sh
```

[`vm-bootstrap.sh`](../tools/vm-bootstrap.sh) checks Debian 13 amd64, enables
`deb-src`, upgrades the system, installs kernel-build, live-build, Debian-packaged
Python (`python3-cryptography`, `python3-yaml`), native E01 build dependencies
(`libewf-dev`, `binutils`, `build-essential`, `debhelper`, `dpkg-dev`), and
forensic integration tools (`ewf-tools`, `fuse3`, `dmsetup`, `sleuthkit`), and
enables `fstrim.timer`.

## 7. Standard `v0.2.0` Build & Verification Targets

Inside `~/vestara` on `vestara-build`:

```bash
make test                   # Full unprivileged Python unit suite (real python3-cryptography)
sudo make test-privileged   # Privileged Mode 1 E01 acquisition & isolated verification suite
make deb                    # Build & Stage-4-verify out/vestara-tools_0.2.0-1_amd64.deb offline
make kernel                 # Build kernel/out/linux-image-6.12.117-vestara_*.deb (if needed)
sudo make kernel-test       # Run 28/28 kernel Evidence Device Protection bypass checks on build VM
make iso                    # Clean lb clean --purge build of out/vestara-os-0.2.0-custom-amd64.iso
make proof                  # Collect text-only proof bundle into proof/v0.2.0/ (post ISO verification)
```

> [!NOTE]
> `libewf-dev`, `gcc`, `libc6-dev`, and `make` are installed on the **build VM**
> (`vestara-build`) for compiling `vestara-tools` and running `sudo make kernel-test`,
> and are **strictly excluded** from the bootable VESTARA OS v0.2.0 Live ISO.

## 8. Snapshot

Shut the VM down (`sudo poweroff`), then on Windows:

```powershell
& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' snapshot vestara-build take clean-base --description "Debian 13 + VESTARA build tools"
```

## Recorded versions

Verified inside `vestara-build` (Debian 13 "trixie" amd64):

| Item | Version |
|---|---|
| Debian | `13.7` (trixie, amd64) |
| Custom kernel | `6.12.117-vestara` (from Debian `linux` `6.12.117-1`, [`kernel/VERSION`](../kernel/VERSION)) |
| live-build | `1:20250505+deb13u1` |
| gcc | `14.2.0` |
| Python | `3.13.5` |
| `python3-cryptography` | `43.0.0` |
| `fuse3` | `3.17.2-3` |
