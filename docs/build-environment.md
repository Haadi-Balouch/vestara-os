# Build environment

Everything in VESTARA is built inside one **Debian 13 "trixie" VirtualBox VM**
called `vestara-build`. Windows is only used for editing and for running the
pure-Python unit tests. The reasons are recorded in
[ADR 0001](adr/0001-debian-13-trixie.md) and [ADR 0003](adr/0003-monorepo-and-git-sync.md).

```mermaid
flowchart LR
    W["Windows workspace<br/>D:\CODING\Operating Systems\Vestara OS"] -- git push --> G["Private GitHub repo"]
    G -- git pull --> B["vestara-build VM<br/>Debian 13, ~/vestara on ext4"]
    B -- "kernel .debs + ISO" --> T["vestara-test VM<br/>boots the ISO"]
    B -- "proof/ logs (git push or scp)" --> G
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
`127.0.0.1:2222`. It stops at the first VBoxManage error. If it fails, paste
the full output.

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

After the reboot, the VM can run headless. Close the window, choose "Continue
running in the background", or start it later with
`& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' startvm vestara-build --type headless`.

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

## 5. Connect the VM to the private GitHub repo

**One time, on GitHub:** create a new **private** repository, e.g.
`vestara-os`, with **no** README, licence or .gitignore (the repo already
has them).

**One time, on Windows**, in the workspace folder:

```powershell
git remote add origin https://github.com/<your-user>/vestara-os.git
git push -u origin main
```

(Git for Windows opens a browser window to sign in the first time.)

**In the VM**, create a key that only this VM uses:

```bash
ssh-keygen -t ed25519 -C "vestara-build" -f ~/.ssh/id_ed25519 -N ""
cat ~/.ssh/id_ed25519.pub
```

On GitHub, open the repository → **Settings → Deploy keys → Add deploy key**,
paste the public key and tick **Allow write access**, so the VM can push
`proof/` logs. Then:

```bash
git clone git@github.com:<your-user>/<repo-name>.git ~/vestara
cd ~/vestara
```

Never build from a VirtualBox shared folder. Always build in `~/vestara`.

## 6. Bootstrap the build tools

```bash
cd ~/vestara
bash tools/vm-bootstrap.sh
```

[`vm-bootstrap.sh`](../tools/vm-bootstrap.sh) checks that this is Debian 13
amd64, enables `deb-src` (needed for `apt-get source linux`), upgrades the
system, installs the build, Python and forensic packages, and enables
`fstrim.timer` so the VDI file can shrink. It can be re-run safely and ends
with a **summary block: paste it back** so the exact versions get recorded.

## 7. Snapshot

Shut the VM down (`sudo poweroff`), then on Windows:

```powershell
& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' snapshot vestara-build take clean-base --description "Debian 13 + VESTARA build tools"
```

If a build ever leaves the VM in a bad state, restore `clean-base`.

## Recorded versions

Verified from `tools/vm-bootstrap.sh` inside `vestara-build` on 2026-11-15:

| Item | Version |
|---|---|
| Debian | `13.7` (trixie, amd64) |
| Running kernel (build VM) | `6.12.117+deb13-amd64` (`6.12.117-1`) |
| live-build | `1:20250505+deb13u1` |
| gcc | `14.2.0` |
| Python | `3.13.5` |
| Debian `linux` source pinned for VESTARA | `6.12.117-1` (recorded in [`kernel/VERSION`](../kernel/VERSION)) |
