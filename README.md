# **CyberHawk Threat Intel**

<div align="center">

<img src="https://media.cyberhawkthreatintel.com/general/1771234479938-y9566.png" width="120" alt="CyberHawk Threat Intel Logo"/>

# sandbox-evasion

**Windows Sandbox Evasion & EUD Fingerprint Spoofing Toolkit**

*Built by Rudra Verma | Senior Cyber Security Architect & Researcher | CyberHawk Threat Intel*

![PowerShell](https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
![Chrome Extension](https://img.shields.io/badge/Chrome_Extension_MV3-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)
![Windows](https://img.shields.io/badge/Windows_10%2F11-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

</div>

---

## Overview

A two-script toolkit for hardening Windows investigation sandboxes against fingerprinting detection. Designed for authorized malware analysis and threat intelligence research where the sandbox must present a convincing EUD (End User Device) profile to evade bot-detection, VM-aware malware, and anti-analysis checks.

| Script | Purpose |
|---|---|
| `eh-sandbox-evasion.ps1` | VM artifact removal + Chrome EUD extension deploy |
| `eh-mitm-setup.ps1` | mitmproxy 12.2.3 install + CA trust + autostart |
| `chrome-extension/` | Standalone MV3 extension source for `spoof.js` v1.2 |

---

## What It Does

### `eh-sandbox-evasion.ps1` (run first)

| Section | What it covers |
|---|---|
| Registry cleanup | Removes `HKLM:\SOFTWARE\Oracle`, `VirtualBox Guest Additions`, WOW6432Node mirrors |
| Service masking | Renames VirtualBox service `DisplayName` values to look like Windows components |
| OEM identity | Patches BIOS registry + OEMInformation to present as Dell Inspiron 15 3570 |
| OS identity | Sets `RegisteredOwner` to a generic name; generates a consumer-style `DESKTOP-XXXXXXX` hostname |
| Chrome extension | Deploys `spoof.js` v1.2 + `manifest.json` to `C:\Tools\eh-eud-ext\`, creates Desktop shortcut |

### `eh-mitm-setup.ps1` (run second)

| Section | What it covers |
|---|---|
| Install | Downloads and silently installs mitmproxy 12.2.3 (skips if already present) |
| CA cert | Launches mitmweb briefly to generate the CA cert, then stops it |
| Trust | Imports the CA cert into `LocalMachine\Root` and `CurrentUser\Root` |
| Autostart | Writes `C:\Tools\start-mitm.ps1` and registers a Task Scheduler `mitmweb-autostart` job (AtLogon) |
| System proxy | Sets `127.0.0.1:8080` as the system HTTPS proxy with bypass for localhost |
| Shortcuts | Creates `CyberHawk Sandbox Chrome.lnk` and `mitmweb UI.lnk` on the Desktop |

### Chrome Extension — `spoof.js` v1.2

Patches 15 browser APIs at `document_start` in the `MAIN` world (before any page script runs). Injected into all frames including iframes (`all_frames: true`).

| # | API patched | Technique |
|---|---|---|
| 1 | `navigator.webdriver` | Delete + redefine on `Navigator.prototype` (defeats fp-collect prototype-getter detection) |
| 2 | CDP artifacts (`cdc_`, `$cdc_`) | Enumerate + delete from `window` |
| 3 | WebGL renderer | `getParameter` override → Intel Inc. / Intel UHD 620 |
| 4 | `navigator.plugins` | Inject 5 PDF plugins if list is empty |
| 5 | Navigator identity | `languages`, `platform`, `hardwareConcurrency`, `deviceMemory` |
| 6 | Screen geometry | `screen.*`, `window.outer*`, `devicePixelRatio` |
| 6a | `window.screenX/Y` | Patch on `Window.prototype` — Chrome marks the instance property non-configurable |
| 7 | Permissions API | Spoof `notifications` → `'default'` |
| 8 | `navigator.userActivation` | `hasBeenActive` + `isActive` → `true` |
| 9 | `window.chrome` | Inject realistic stub if absent |
| 10 | `navigator.connection` | Inject ethernet/4g stub if absent |
| 11 | User-Agent | Strip `HeadlessChrome` label (headless mode only) |
| 12 | Canvas fingerprint | XOR 1 bit in toDataURL + getImageData on small canvases |
| 13 | AudioBuffer | ±0.0001 noise on getChannelData |
| 14 | `performance.now()` | ±0.005% random jitter |
| 15 | `Intl.DateTimeFormat` | Force `America/New_York` when no `timeZone` set |

---

## Prerequisites

- Windows 10/11 (x86-64)
- PowerShell 5.1+ running as **Administrator**
- Google Chrome installed at `C:\Program Files\Google\Chrome\Application\chrome.exe`
- Internet access for mitmproxy installer download (one-time, `eh-mitm-setup.ps1` only)

---

## Quick Start — One-Time Setup

```powershell
# Run as Administrator
Set-ExecutionPolicy Bypass -Scope Process -Force

# Step 1: Remove VM artifacts + deploy Chrome EUD extension
.\eh-sandbox-evasion.ps1

# Step 2: Install MITM proxy + CA trust + autostart + Desktop shortcuts
.\eh-mitm-setup.ps1

# Step 3: Reboot (required for computer-name change + autostart to take effect)
Restart-Computer -Force
```

After reboot, four shortcuts are on your Desktop:

| Shortcut | Purpose |
|---|---|
| `START-MITM.bat` | Manually start / restart mitmweb (use if it crashed) |
| `Clear MITM Flows` | **Clear all captured flows** — run this before every new investigation |
| `CyberHawk Sandbox Chrome` | Investigation browser (EUD spoof + proxy active) |
| `mitmweb UI` | Opens Chrome to `http://127.0.0.1:8081` (flow inspector) |

---

## Per-Investigation Session Workflow

**Every single investigation session follows this order — no exceptions:**

```
1. Click "Clear MITM Flows"         ← wipe flows from the previous session
2. Click "CyberHawk Sandbox Chrome" ← browse the target URL
3. Investigate in mitmweb UI         ← http://127.0.0.1:8081  pw: cyberhawk
4. Click "Clear MITM Flows" again    ← clean up before closing
```

> **Why clear flows every session?** mitmweb keeps all captured flows in memory across browser restarts. Without clearing, flows from a previous investigation bleed into the next one — you end up with mixed traffic from multiple targets in the same capture.

**mitmweb autostart:** After running `eh-mitm-setup.ps1`, a Windows Task Scheduler job (`mitmweb-autostart`) fires at every logon and starts mitmweb automatically in the background. You do **not** need to click `START-MITM.bat` on a fresh login — only use it if mitmweb crashes mid-session.

---

## mitmweb UI

Flow inspector: `http://127.0.0.1:8081` — password: `cyberhawk`

> **Change the default password** by editing `$MITM_PASSWORD` in `eh-mitm-setup.ps1` before running it, then re-run the script.

---

## What This Does NOT Do

- **Does not delete VBox driver services** (`VBoxGuest`, `VBoxVideo`) — the VM needs them for display/interaction
- **Does not permanently patch the HARDWARE hive** — it is volatile and rebuilt at every boot
- **Does not rename `.sys` files** — high risk of BSOD
- **Does not bypass fingerprinting on the HOST** — for BIOS/SMBIOS spoofing on the host, use a separate VirtualBox masquerade tool applied to the VM configuration

For full hardware-layer evasion (SMBIOS, DMI, MAC address), configure your hypervisor to present custom BIOS strings before booting the guest OS.

---

## Idempotency

Both scripts are safe to re-run. Registry keys that already have the target values are skipped; services not present are skipped; CA certs already in the trust store are skipped; the Task Scheduler entry is replaced (not duplicated).

---

## Version History

| Version | Date | Changes |
|---|---|---|
| v1.2 | 2026-12-14 | `Navigator.prototype.webdriver` delete+redefine (defeats fp-collect); `Window.prototype.screenX/Y/Left/Top` patch; `all_frames: true` in manifest |
| v1.1 | 2026-12-14 | Instance-level webdriver patch; mitmweb autostart via Task Scheduler; Chrome opens with EUD extension flags |
| v1.0 | 2026-12 | Initial release: VBox registry cleanup, service masking, OEM identity, basic Chrome extension |

---

## License

MIT — see [LICENSE](LICENSE)

---

## Connect with CyberHawk Threat Intel

| | |
|---|---|
| 🌐 Web App | [cyberhawkthreatintel.com](https://www.cyberhawkthreatintel.com) |
| ▶️ YouTube | [@cyberhawkconsultancy](https://www.youtube.com/@cyberhawkconsultancy) · [@cyberhawkk](https://www.youtube.com/@cyberhawkk) |
| 🎵 TikTok | [@cyberhawkthreatintel](https://tiktok.com/@cyberhawkthreatintel) |
| 🐦 X | [@cyberhawkintel](https://twitter.com/cyberhawkintel) |
| 💬 Telegram | [@cyberhawkthreatintel](https://t.me/cyberhawkthreatintel) |

> ⚠️ Authorized security research & penetration testing only. Unauthorized use is illegal.
