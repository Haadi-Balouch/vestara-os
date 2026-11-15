# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
    Creates the VESTARA build VM in VirtualBox.

.DESCRIPTION
    Debian 13 netinst ISO attached, BIOS firmware, 8 GB RAM, 4 vCPUs,
    80 GB dynamically allocated VDI (TRIM enabled so it can shrink again),
    NAT networking with SSH forwarded to 127.0.0.1:2222.
    Every VBoxManage call is checked; the script stops at the first error.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\windows\create-build-vm.ps1 -IsoPath D:\ISOs\debian-13.2.0-amd64-netinst.iso
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $IsoPath,
    [string] $Name = 'vestara-build',
    [string] $BaseFolder = 'D:\VMs',
    [int] $MemoryMB = 8192,
    [int] $Cpus = 4,
    [int] $DiskGB = 80,
    [int] $SshPort = 2222,
    [switch] $Start
)

$ErrorActionPreference = 'Stop'

$VBox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path -LiteralPath $VBox)) { throw "VBoxManage.exe not found at $VBox" }

function Invoke-VBox {
    & $VBox @args
    if ($LASTEXITCODE -ne 0) {
        throw "VBoxManage $($args -join ' ') failed with exit code $LASTEXITCODE"
    }
}

# ---- Pre-flight checks -----------------------------------------------------
$IsoPath = (Resolve-Path -LiteralPath $IsoPath).Path
if ($IsoPath -notmatch 'debian-13\.[0-9.]+-amd64-netinst\.iso$') {
    Write-Warning "ISO name does not look like a Debian 13 amd64 netinst image: $IsoPath"
}

$existing = & $VBox list vms
if ($existing -match ('^"' + [regex]::Escape($Name) + '"')) {
    throw "A VM called '$Name' already exists. Delete or rename it first."
}

$drive = (Split-Path -Qualifier $BaseFolder).TrimEnd(':')
$freeGB = [math]::Round((Get-PSDrive -Name $drive).Free / 1GB)
Write-Host "Free space on ${drive}: $freeGB GB"
if ($freeGB -lt 60) {
    Write-Warning "Less than 60 GB free on ${drive}:. Kernel and ISO builds will fill the disk."
}

New-Item -ItemType Directory -Force -Path $BaseFolder | Out-Null
$vmDir = Join-Path $BaseFolder $Name
$vdi = Join-Path $vmDir "$Name.vdi"

# ---- VM definition ---------------------------------------------------------
Invoke-VBox createvm --name $Name --ostype Debian_64 --basefolder $BaseFolder --register
Invoke-VBox modifyvm $Name --memory $MemoryMB --cpus $Cpus --ioapic on --firmware bios
Invoke-VBox modifyvm $Name --rtcuseutc on --graphicscontroller vmsvga --vram 16
Invoke-VBox modifyvm $Name --audio-enabled off
Invoke-VBox modifyvm $Name --boot1 dvd --boot2 disk --boot3 none --boot4 none
Invoke-VBox modifyvm $Name --nic1 nat --natpf1 "ssh,tcp,127.0.0.1,$SshPort,,22"

# ---- Storage ---------------------------------------------------------------
Invoke-VBox createmedium disk --filename $vdi --size ($DiskGB * 1024) --format VDI --variant Standard
Invoke-VBox storagectl $Name --name SATA --add sata --controller IntelAhci --portcount 2 --hostiocache on
Invoke-VBox storageattach $Name --storagectl SATA --port 0 --device 0 --type hdd --medium $vdi --nonrotational on --discard on
Invoke-VBox storageattach $Name --storagectl SATA --port 1 --device 0 --type dvddrive --medium $IsoPath

Write-Host ""
Write-Host "Created VM '$Name' in $vmDir"
Write-Host "  RAM ${MemoryMB} MB, $Cpus vCPUs, ${DiskGB} GB dynamic disk, SSH -> 127.0.0.1:$SshPort"
Write-Host "Next: install Debian as described in docs/build-environment.md, section 3."

if ($Start) {
    Invoke-VBox startvm $Name --type gui
}
