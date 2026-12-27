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
| `eh-sandbox-evasion.ps1` | Timezone→egress, desktop OS identity, VBox+VMware artifact removal, EUD extension deploy |
| `eh-mitm-setup.ps1` | mitmproxy 12.2.3 install + CA trust + autostart |
| `chrome-extension/` | Standalone MV3 extension source for `spoof.js` **v2.0** (no-op on genuine Windows) |

> **Measured results:** see [`MEASURED-RESULTS.md`](MEASURED-RESULTS.md) for the before/after 8-context fidelity-gate table from a real VMware Windows VM. Headline: after this toolkit runs, the **only** remaining gate failure is the **software GPU** — a hypervisor/hardware wall, not something a script can honestly fix.

---

## What It Does

### `eh-sandbox-evasion.ps1` (run first)

| Section | What it covers |
|---|---|
| **Timezone → egress** | `Set-TimeZone` to the egress country (`-EgressTimeZone`). A clock that disagrees with the egress IP is an instant tell — this is the single biggest, cheapest fidelity win |
| OS identity | Desktop `ProductName`/`EditionID` (removes "Server 20xx Evaluation"), generic `RegisteredOwner`, consumer `DESKTOP-XXXXXXX` hostname |
| Registry cleanup | Removes `HKLM:\SOFTWARE\Oracle`, `VirtualBox Guest Additions`, **and `VMware, Inc.`** keys + WOW6432Node mirrors |
| Service masking | Renames VirtualBox **and VMware** service `DisplayName` values to look like Windows components (never disables the display/guest drivers) |
| OEM identity | Patches BIOS registry + OEMInformation to present as Dell Inspiron 15 3570 |
| Chrome extension | Deploys `chrome-extension/` (`spoof.js` **v2.0**) to `C:\Tools\eh-eud-ext\`, creates Desktop shortcut |

### `eh-mitm-setup.ps1` (run second)

| Section | What it covers |
|---|---|
| Install | Downloads and silently installs mitmproxy 12.2.3 (skips if already present) |
| CA cert | Launches mitmweb briefly to generate the CA cert, then stops it |
| Trust | Imports the CA cert into `LocalMachine\Root` and `CurrentUser\Root` |
| Autostart | Writes `C:\Tools\start-mitm.ps1` and registers a Task Scheduler `mitmweb-autostart` job (AtLogon) |
| System proxy | Sets `127.0.0.1:8080` as the system HTTPS proxy with bypass for localhost |
| Shortcuts | Creates `CyberHawk Sandbox Chrome.lnk` and `mitmweb UI.lnk` on the Desktop |

### Chrome Extension — `spoof.js` **v2.0** (philosophy change)

**On a genuine Windows host, do NOT spoof genuine signals.** Chrome already reports the
real `navigator.platform`, cores, UA, fonts, canvas, audio, timezone, `window.chrome`, and
plugins. v1.x wrapped those natives and forced fake values — which was both **inert** (branded
Chrome 137+ ignores `--load-extension`, so it never ran) **and harmful** (if forced to load it
added 100+ detector tells: non-native function source, enumerable own-properties on `navigator`,
per-call-random canvas/audio noise, a timezone that contradicted the clock, and 8 cores on a
2‑vCPU VM). Measured against an 8-context fingerprint gate, v1.x scored **100+ failures** when run.

**v2.0 defaults to a NO-OP:** it only strips automation artifacts (`cdc_`/`$cdc_`, `__pw*`) and
otherwise leaves the page untouched. The environment is fixed at the OS/hypervisor layer
(timezone, GPU, identity) — not with in-page JS.

A set of **correctly-implemented** override primitives is provided but **OFF by default**
(`CH_SPOOF.*`). When enabled they are shaped to survive a native-code / own-property /
deterministic-noise audit (Proxy-wrapped natives keep `[native code]` toString and `.name`;
canvas/audio noise is seeded **per-session, not per-call**). Even so, overriding `navigator`
getters or the WebGL string remains detectable (workers keep the real value; WebGPU + rendered
pixels reveal a software GPU) — so treat overrides as a last resort and prefer a real EUD.

> **Worker limit:** a `MAIN`-world content script cannot reach dedicated/shared/service workers.
> Any override applies to the page/iframes only; workers keep the genuine value, so an override
> *creates* a page-vs-worker contradiction. This is why the v3 pipeline drives via CDP instead.

**What v2.0 removed from v1.x** (each was a measured tell on genuine Windows): WebGL/plugins/
screen/connection/`window.chrome`/UA/`performance.now`/`Intl` timezone overrides, the
`navigator.webdriver` redefine (already `false`; redefining it makes the getter non-native), and
per-call-random canvas/audio noise.

### Loading the extension on Chrome 159 (`--load-extension` is dead)

`--load-extension` is **ignored by branded Chrome 137+**. Measured on Chrome 159:

| Method | Works? | Notes |
|---|---|---|
| `--load-extension` flag | ❌ | Silently ignored on branded builds since Chrome 137 |
| Policy `ExtensionInstallForcelist` (local `.crx`, `file://` or `http://localhost` update URL) | ❌ (unmanaged) | **Measured:** ignored by unmanaged Chrome; needs CBCM/domain enrollment + an **HTTPS**-hosted update manifest |
| **Dev-mode "Load unpacked" in a persistent profile** | ✅ | `chrome://extensions` → Developer mode → Load unpacked → `C:\Tools\eh-eud-ext`. Persists in that profile. **Recommended for the manual analyst workflow.** |

### GPU — the hard wall (read before expecting a PASS)

On a VMware VM, Chrome reports WebGL renderer **"Microsoft Basic Render Driver" (software WARP)**
because the paravirtual **VMware SVGA 3D** adapter gives Chrome's ANGLE no usable Direct3D path.
`--ignore-gpu-blocklist` does **not** change this (measured — WebGPU still reports `warp`). A
JS/extension rename of the WebGL string is **detectable** (workers + WebGPU + rendered pixels
disagree with the claim) and is deliberately off by default. **The only real fix is a real GPU:**
hypervisor GPU passthrough / vGPU, or a small physical Windows PC. Expect the fidelity gate to
FAIL on GPU alone until the VM has a real GPU.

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
| **v2.0** | 2026-12-27 | **Philosophy change — no-op on genuine Windows.** `eh-sandbox-evasion.ps1`: added timezone→egress, desktop OS identity (ProductName/EditionID), VMware artifact+service masking; deploys extension from `chrome-extension/`. `spoof.js` v2.0: removed every genuine-signal override (they were measured tells), kept only automation-artifact stripping; added correctly-shaped, off-by-default override primitives (Proxy-wrapped natives, deterministic per-session noise). Documented the dead `--load-extension`, the measured force-install limits, and the GPU hard wall. Added `MEASURED-RESULTS.md`. |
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
