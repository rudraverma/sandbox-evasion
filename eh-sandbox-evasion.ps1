#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CyberHawk EH Sandbox Evasion + EUD Setup  (v2.0)
    One-shot hardening for a Windows analysis VM so it presents as a genuine
    end-user device (EUD): strip hypervisor artifacts, fix OS identity, set the
    clock to the egress country, and deploy the (no-op-by-default) EUD extension.

.DESCRIPTION
    Layers, in order of how much they actually move an 8-context fingerprint gate:
      1. Timezone  — set the OS clock to the EGRESS country (biggest, cheapest win).
                     A clock that disagrees with the egress IP is an instant tell.
      2. OS identity — desktop ProductName/EditionID, registered owner, OEM/BIOS,
                     consumer hostname. Removes "Server 20xx Evaluation" / VM owner tells.
      3. Hypervisor artifacts — VirtualBox AND VMware registry + service-name masking
                     (never disable the display/guest drivers — the VM breaks).
      4. Chrome EUD extension — deploy chrome-extension\ (spoof.js v2.0). On genuine
                     Windows this is a NO-OP (every signal is already genuine); it only
                     strips automation artifacts. See the extension README before enabling
                     any override — overriding genuine signals is itself detectable.

    WHAT THIS CANNOT FIX (measured on a VMware VM, 2026-12-27):
      - GPU. Chrome reports "Microsoft Basic Render Driver" (software WARP) because the
        paravirtual VMware SVGA 3D adapter gives ANGLE no usable D3D path. --ignore-gpu-
        blocklist does NOT change this. The ONLY fix is a real GPU (hypervisor passthrough/
        vGPU, or a physical PC). A WebGL-string spoof is detectable (workers + WebGPU +
        rendered pixels disagree) and is deliberately OFF by default. Expect the gate to
        FAIL on GPU alone until the VM has a real GPU.

.NOTES
    Author  : CyberHawk Threat Intel - Rudra Verma
    Version : 2.0 - 2026-12-27
    Usage   : .\eh-sandbox-evasion.ps1 -EgressTimeZone "New Zealand Standard Time"
              Run as Administrator. Safe to re-run (idempotent).
              -EgressTimeZone must be a valid Windows tzid (Get-TimeZone -ListAvailable).
#>

param(
    [string]$EgressTimeZone = "New Zealand Standard Time",   # MATCH your egress country
    [string]$DesktopProductName = "Windows 10 Pro",
    [string]$DesktopEditionID   = "Professional",
    [string]$RegisteredOwner    = "James Mitchell"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

$EXT_SRC    = Join-Path $PSScriptRoot "chrome-extension"       # source of truth for the extension
$EXT_PATH   = "C:\Tools\eh-eud-ext"
$LNK_TOOLS  = "C:\Tools\chrome-sandbox.lnk"
$LNK_DESK   = "$env:USERPROFILE\Desktop\CyberHawk Sandbox Chrome.lnk"
$CHROME_EXE = "C:\Program Files\Google\Chrome\Application\chrome.exe"
# NOTE: --load-extension is IGNORED by branded Chrome 137+ (so the extension will NOT load
# from this flag). It is kept only to pin a clean profile; load the extension via dev-mode
# "Load unpacked" once in a persistent profile, or force-install on a MANAGED fleet (see end).
$CHROME_ARGS = '--disable-blink-features=AutomationControlled --no-first-run --no-default-browser-check'

function Write-Step { param($m) Write-Host "[+] $m" -ForegroundColor Cyan }
function Write-Skip { param($m) Write-Host "[=] $m" -ForegroundColor Gray }
function Write-Warn { param($m) Write-Host "[!] $m" -ForegroundColor Yellow }
function Write-Done { param($m) Write-Host "[OK] $m" -ForegroundColor Green }

Write-Host "`n=== CyberHawk Sandbox Evasion + EUD Setup v2.0 ===`n" -ForegroundColor Cyan

# ============================================================================
# SECTION 1 - Timezone -> egress country  (the single biggest fidelity win)
# A browser's Intl zone + Date offset come from the OS clock. If they disagree
# with the egress IP's country, the device is instantly flagged. Set them equal.
# ============================================================================
Write-Host "-- Section 1: Timezone -> egress --" -ForegroundColor DarkGray
try {
    $before = (Get-TimeZone).Id
    Set-TimeZone -Id $EgressTimeZone
    Write-Step "Timezone: '$before' -> '$((Get-TimeZone).Id)'  (REVERT: Set-TimeZone -Id '$before')"
} catch { Write-Warn "Set-TimeZone failed for '$EgressTimeZone' - check the tzid" }

# ============================================================================
# SECTION 2 - OS identity (desktop ProductName/Edition, owner)
# Removes "Windows Server 20xx ... Evaluation" and VM-ish owner tells. Cosmetic
# (registry) but cross-checked by some kits.
# ============================================================================
Write-Host "-- Section 2: OS identity --" -ForegroundColor DarkGray
$nt = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$beforePN = (Get-ItemProperty $nt).ProductName
$beforeED = (Get-ItemProperty $nt).EditionID
Set-ItemProperty -Path $nt -Name "ProductName" -Value $DesktopProductName
Set-ItemProperty -Path $nt -Name "EditionID"   -Value $DesktopEditionID
Set-ItemProperty -Path $nt -Name "RegisteredOwner"        -Value $RegisteredOwner
Set-ItemProperty -Path $nt -Name "RegisteredOrganization" -Value ""
Write-Step "ProductName '$beforePN' -> '$DesktopProductName'; EditionID '$beforeED' -> '$DesktopEditionID'"
Write-Step "REVERT: Set-ItemProperty '$nt' ProductName '$beforePN'; EditionID '$beforeED'"

$current = $env:COMPUTERNAME
if ($current -match '^DESKTOP-[A-Z0-9]{7}$') {
    Write-Skip "Computer name already consumer-style: $current"
} else {
    $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    $suffix = -join ((1..7) | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
    Rename-Computer -NewName "DESKTOP-$suffix" -Force
    Write-Step "Computer name -> DESKTOP-$suffix (effective after reboot)"
}

# ============================================================================
# SECTION 3 - Hypervisor artifact cleanup (VirtualBox + VMware)
# SOFTWARE-hive keys and service DISPLAY names only. NEVER disable the guest/
# display drivers (Start=4) - the VM loses its display and dies.
# ============================================================================
Write-Host "-- Section 3: Hypervisor artifact cleanup --" -ForegroundColor DarkGray
foreach ($k in @(
    "HKLM:\SOFTWARE\Oracle", "HKLM:\SOFTWARE\WOW6432Node\Oracle",
    "HKLM:\SOFTWARE\VirtualBox Guest Additions", "HKLM:\SOFTWARE\WOW6432Node\VirtualBox Guest Additions",
    "HKLM:\SOFTWARE\VMware, Inc.", "HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.")) {
    if (Test-Path $k) { Remove-Item $k -Recurse -Force; Write-Step "Removed: $k" } else { Write-Skip "Not present: $k" }
}
# Service DISPLAY-name masking (display name only; binaries/keys untouched).
$svcMap = @{
    "VBoxGuest" = "Windows HAL Extension"; "VBoxMouse" = "Windows Pointing Device"
    "VBoxService" = "Windows Integration Service"; "VBoxSF" = "Windows Shared FS"
    "VBoxVideo" = "Windows Display Miniport"; "VBoxWddm" = "Windows WDDM Adapter"
    "vmtools" = "Windows Integration Service"; "VMTools" = "Windows Integration Service"
    "vm3dservice" = "Windows Display Service"; "vmvss" = "Windows VSS Helper"
    "vmmemctl" = "Windows Memory Manager"; "VMwareCAFManagementAgentHost" = "Windows Management Host"
}
foreach ($s in $svcMap.GetEnumerator()) {
    $p = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Key)"
    if (Test-Path $p) { Set-ItemProperty $p -Name "DisplayName" -Value $s.Value; Write-Step "Masked service: $($s.Key)" }
}

# OEM / BIOS identity (OEMInformation persists; BIOS hive is volatile/cosmetic).
$oem = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation"
if (-not (Test-Path $oem)) { New-Item -Path $oem -Force | Out-Null }
Set-ItemProperty $oem -Name "Manufacturer" -Value "Dell Inc."
Set-ItemProperty $oem -Name "Model"        -Value "Inspiron 15 3570"
Write-Step "OEM information set (persistent)"
$bios = "HKLM:\HARDWARE\DESCRIPTION\System\BIOS"
if (Test-Path $bios) {
    @{ SystemManufacturer="Dell Inc."; SystemProductName="Inspiron 15 3570"; SystemFamily="Inspiron";
       BaseBoardManufacturer="Dell Inc."; BIOSVendor="Dell Inc."; BIOSVersion="1.14.0" }.GetEnumerator() |
       ForEach-Object { Set-ItemProperty $bios -Name $_.Key -Value $_.Value }
    Write-Step "BIOS strings patched (session-level; use a host-side SMBIOS masquerade for persistence)"
}

# ============================================================================
# SECTION 4 - Deploy the EUD extension (spoof.js v2.0) from .\chrome-extension
# v2.0 is a NO-OP on genuine Windows (strips automation artifacts only). It does
# NOT wrap natives, force a timezone, claim fake cores, or rename the GPU by
# default - all of those are detector tells and all were removed from v1.x.
# ============================================================================
Write-Host "-- Section 4: EUD extension (v2.0, no-op default) --" -ForegroundColor DarkGray
if (Test-Path (Join-Path $EXT_SRC "spoof.js")) {
    New-Item -ItemType Directory -Path $EXT_PATH -Force | Out-Null
    Copy-Item (Join-Path $EXT_SRC "*") $EXT_PATH -Recurse -Force
    Write-Step "Deployed chrome-extension\ -> $EXT_PATH"
} else {
    Write-Warn "chrome-extension\ not found next to this script - extension NOT deployed"
}

# ============================================================================
# SECTION 5 - Chrome shortcut (clean profile; extension load is manual - see below)
# ============================================================================
Write-Host "-- Section 5: Chrome shortcut --" -ForegroundColor DarkGray
if (Test-Path $CHROME_EXE) {
    $WS = New-Object -ComObject WScript.Shell
    foreach ($lp in @($LNK_TOOLS, $LNK_DESK)) {
        $l = $WS.CreateShortcut($lp)
        $l.TargetPath = $CHROME_EXE; $l.Arguments = $CHROME_ARGS
        $l.WorkingDirectory = Split-Path $CHROME_EXE
        $l.Description = "CyberHawk EUD Sandbox Chrome"
        $l.Save(); Write-Step "Shortcut: $lp"
    }
} else { Write-Warn "Chrome not found - shortcuts skipped" }

Write-Host "`n=== Setup complete ===`n" -ForegroundColor Green
Write-Host @"
LOADING THE EXTENSION ON CHROME 159 (--load-extension is DEAD on branded Chrome 137+):
  Manual (reliable, unmanaged Chrome):  chrome://extensions -> Developer mode ON ->
        'Load unpacked' -> $EXT_PATH   (persists in that profile).
  Managed fleet (CBCM / domain GPO):    pack to .crx, host an HTTPS update manifest, and set
        HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist = '<id>;https://.../update.xml'
        (MEASURED 2026-12-27: force-install is IGNORED by UNMANAGED Chrome, and file:// / http://
         localhost update URLs do not install - enrollment + HTTPS hosting are required).

GPU: if the fingerprint gate still FAILs after this, it is almost certainly the software GPU.
     Give the VM a real GPU (passthrough/vGPU) or use a physical PC. Do NOT spoof the WebGL string.

Next: reboot once (hostname), then verify with the 8-context fidelity gate (check.mjs).
"@ -ForegroundColor Gray
