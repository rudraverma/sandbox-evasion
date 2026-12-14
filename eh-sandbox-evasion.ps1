#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CyberHawk EH Sandbox Evasion + EUD Setup
    One-shot: Run once on any fresh Windows VM to remove VM artifacts and
    deploy the Chrome EUD fingerprint spoofing extension.

.DESCRIPTION
    Covers three layers:
      1. Registry — Remove VirtualBox SOFTWARE artifacts; mask service names
      2. OS Identity — OEM info, registered owner
      3. Chrome EUD — Deploy spoof.js v1.2 + correct shortcut flags

    What this does NOT do (intentionally):
      - Delete VBox driver services (VM breaks without VBoxGuest/VBoxVideo)
      - Modify HARDWARE hive (volatile, rebuilt at boot — use vb-masquerade.ps1 on the HOST for BIOS/SMBIOS)
      - Rename .sys files (blue screen risk)

    After running: reboot once so computer-name change takes effect.

.NOTES
    Author  : CyberHawk Threat Intel — Rudra Verma
    Version : 1.2 — 2026-12-14
    Usage   : .\eh-sandbox-evasion.ps1
              Run as Administrator. Safe to re-run (idempotent).
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

# ── Paths (change here if deploying to a different VM layout) ────────────────
$EXT_PATH   = "C:\Tools\eh-eud-ext"
$LNK_TOOLS  = "C:\Tools\chrome-sandbox.lnk"
$LNK_DESK   = "$env:USERPROFILE\Desktop\CyberHawk Sandbox Chrome.lnk"
$CHROME_EXE = "C:\Program Files\Google\Chrome\Application\chrome.exe"
$CHROME_ARGS = '--load-extension="C:\Tools\eh-eud-ext" --disable-extensions-except="C:\Tools\eh-eud-ext" --disable-blink-features=AutomationControlled --no-first-run --no-default-browser-check'

function Write-Step  { param($msg) Write-Host "[+] $msg" -ForegroundColor Cyan   }
function Write-Skip  { param($msg) Write-Host "[=] $msg" -ForegroundColor Gray   }
function Write-Warn  { param($msg) Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-Done  { param($msg) Write-Host "[✓] $msg" -ForegroundColor Green  }

Write-Host ""
Write-Host "══════════════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host "  CyberHawk Sandbox Evasion + EUD Setup v1.2" -ForegroundColor Cyan
Write-Host "══════════════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host ""


# ════════════════════════════════════════════════════════════════════════════
# SECTION 1 — VirtualBox registry artifact removal
# These keys live in the SOFTWARE hive (persistent across reboots) and are
# checked by malware + WMI fingerprinters to detect VirtualBox.
# ════════════════════════════════════════════════════════════════════════════
Write-Host "── Section 1: VirtualBox registry cleanup ──" -ForegroundColor DarkGray

$vboxSoftwareKeys = @(
    "HKLM:\SOFTWARE\Oracle",
    "HKLM:\SOFTWARE\WOW6432Node\Oracle",
    "HKLM:\SOFTWARE\VirtualBox Guest Additions",
    "HKLM:\SOFTWARE\WOW6432Node\VirtualBox Guest Additions"
)
foreach ($k in $vboxSoftwareKeys) {
    if (Test-Path $k) {
        Remove-Item -Path $k -Recurse -Force
        Write-Step "Removed: $k"
    } else {
        Write-Skip "Not present: $k"
    }
}

# ACPI/hardware hive entries — volatile (rebuilt at boot), but patch session-level
# vb-masquerade.ps1 on the HOST is the durable fix for these.
$vboxAcpiKeys = @(
    "HKLM:\HARDWARE\ACPI\DSDT\VBOX__",
    "HKLM:\HARDWARE\ACPI\FADT\VBOX__",
    "HKLM:\HARDWARE\ACPI\RSDT\VBOX__"
)
foreach ($k in $vboxAcpiKeys) {
    if (Test-Path $k) {
        Remove-Item -Path $k -Recurse -Force
        Write-Step "Removed (session): $k"
    } else {
        Write-Skip "Not present: $k"
    }
}
Write-Warn "HARDWARE hive changes are session-only. Run vb-masquerade.ps1 on the HOST for persistence."


# ════════════════════════════════════════════════════════════════════════════
# SECTION 2 — VirtualBox service display name masking
# Do NOT set Start=4 (disabled) — VBoxGuest/VBoxVideo are needed for display.
# Instead rename DisplayName so it doesn't scream "VirtualBox" in process lists.
# ════════════════════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "── Section 2: VirtualBox service masking ──" -ForegroundColor DarkGray

$vboxServiceMap = @{
    "VBoxGuest"   = "Windows Hardware Abstraction Layer"
    "VBoxMouse"   = "Windows Pointing Device Coordinator"
    "VBoxService" = "Windows VM Integration Services"
    "VBoxSF"      = "Windows Shared Filesystem Provider"
    "VBoxVideo"   = "Windows Display Miniport Driver"
    "VBoxWddm"    = "Windows WDDM Graphics Adapter"
}
foreach ($svc in $vboxServiceMap.GetEnumerator()) {
    $svcPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Key)"
    if (Test-Path $svcPath) {
        Set-ItemProperty -Path $svcPath -Name "DisplayName" -Value $svc.Value
        Write-Step "Masked: $($svc.Key) → '$($svc.Value)'"
    } else {
        Write-Skip "Service not present: $($svc.Key)"
    }
}


# ════════════════════════════════════════════════════════════════════════════
# SECTION 3 — OEM / hardware identity patches
# HARDWARE hive is volatile but SOFTWARE mirrors are persistent.
# Sets OEM info visible in System Properties, WMI Win32_ComputerSystem, etc.
# ════════════════════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "── Section 3: OEM / hardware identity ──" -ForegroundColor DarkGray

# HARDWARE\DESCRIPTION\System\BIOS — session-level only (volatile)
$biosPath = "HKLM:\HARDWARE\DESCRIPTION\System\BIOS"
if (Test-Path $biosPath) {
    $biosPatches = @{
        "SystemManufacturer"    = "Dell Inc."
        "SystemProductName"     = "Inspiron 15 3570"
        "SystemFamily"          = "Inspiron"
        "SystemVersion"         = ""
        "BaseBoardManufacturer" = "Dell Inc."
        "BaseBoardProduct"      = "0FKV29"
        "BIOSVendor"            = "Dell Inc."
        "BIOSVersion"           = "1.14.0"
        "BIOSReleaseDate"       = "12/15/2021"
    }
    foreach ($kv in $biosPatches.GetEnumerator()) {
        Set-ItemProperty -Path $biosPath -Name $kv.Key -Value $kv.Value
    }
    Write-Step "BIOS registry patched (session-level)"
}

# OEMInformation — persistent (shows in Settings > About)
$oemPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation"
if (-not (Test-Path $oemPath)) { New-Item -Path $oemPath -Force | Out-Null }
Set-ItemProperty -Path $oemPath -Name "Manufacturer" -Value "Dell Inc."
Set-ItemProperty -Path $oemPath -Name "Model"        -Value "Inspiron 15 3570"
Write-Step "OEM information set (persistent)"

# VideoController string — session-level
$vidPath = "HKLM:\HARDWARE\DESCRIPTION\System"
Set-ItemProperty -Path $vidPath -Name "VideoBiosVersion" -Value "Intel(R) UHD Graphics 620" -ErrorAction SilentlyContinue


# ════════════════════════════════════════════════════════════════════════════
# SECTION 4 — OS Identity
# Registered Owner and Organisation show in WMI Win32_OperatingSystem and winver.
# ════════════════════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "── Section 4: OS identity ──" -ForegroundColor DarkGray

$ntPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
Set-ItemProperty -Path $ntPath -Name "RegisteredOwner"        -Value "James Mitchell"
Set-ItemProperty -Path $ntPath -Name "RegisteredOrganization" -Value ""
Write-Step "Registered owner: James Mitchell"

# Computer name — skip if already consumer-style (DESKTOP-XXXXXXX)
$currentName = $env:COMPUTERNAME
if ($currentName -match '^DESKTOP-[A-Z0-9]{7}$') {
    Write-Skip "Computer name already consumer-style: $currentName"
} else {
    $chars  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    $suffix = -join ((1..7) | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
    $newName = "DESKTOP-$suffix"
    Rename-Computer -NewName $newName -Force
    Write-Step "Computer name → $newName  (takes effect after reboot)"
}


# ════════════════════════════════════════════════════════════════════════════
# SECTION 5 — Chrome EUD Extension (spoof.js v1.2)
# Changes from v1.1:
#   - Patch Navigator.prototype.webdriver (not just instance) — fixes fp-collect prototype detection
#   - Patch Window.prototype.screenX/Y/Left/Top — fixes wScreenX leak when window is off-screen
#   - all_frames: true in manifest — patch injected into iframes too
#   - match_about_blank kept for about:blank frames
# ════════════════════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "── Section 5: Chrome EUD extension ──" -ForegroundColor DarkGray

if (-not (Test-Path $EXT_PATH)) {
    New-Item -ItemType Directory -Path $EXT_PATH -Force | Out-Null
}

# manifest.json
@'
{
  "manifest_version": 3,
  "name": "EH EUD Spoof",
  "version": "1.2",
  "description": "CyberHawk EUD fingerprint normaliser — v1.2",
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "js": ["spoof.js"],
      "run_at": "document_start",
      "world": "MAIN",
      "all_frames": true,
      "match_about_blank": true
    }
  ]
}
'@ | Set-Content -Path "$EXT_PATH\manifest.json" -Encoding UTF8
Write-Step "manifest.json written (v1.2, all_frames:true)"

# spoof.js — full improved version
# Sections: webdriver, CDP artifacts, WebGL, plugins, navigator identity,
# screen geometry, permissions, userActivation, window.chrome, connection,
# UA, canvas noise, AudioContext noise, performance.now noise, Intl.DateTimeFormat
@'
(function () {
  'use strict';

  // ── Helpers ────────────────────────────────────────────────────────────────
  function def(o, p, v) {
    try {
      Object.defineProperty(o, p, { get: () => v, configurable: true, enumerable: true });
    } catch (e) {}
  }

  // ── 1. navigator.webdriver ──────────────────────────────────────────────────
  // Patch Navigator.prototype directly — fp-collect reads the prototype getter,
  // not just the instance, to detect [IsWebDriverActive] internal slot.
  // delete first so Object.getOwnPropertyDescriptor(Navigator.prototype,'webdriver')
  // returns undefined (the gold standard — no getter to call at all).
  try { delete Navigator.prototype.webdriver; } catch (e) {}
  try {
    Object.defineProperty(Navigator.prototype, 'webdriver', {
      get: () => undefined, configurable: true, enumerable: false
    });
  } catch (e) {}
  try {
    Object.defineProperty(navigator, 'webdriver', {
      get: () => undefined, configurable: true, enumerable: false
    });
  } catch (e) {}

  // ── 2. CDP / automation artifacts ──────────────────────────────────────────
  for (const k of Object.keys(window)) {
    if (k.startsWith('cdc_') || k.startsWith('$cdc_')) {
      try { delete window[k]; } catch (e) {}
    }
  }

  // ── 3. WebGL — Intel UHD 620 ───────────────────────────────────────────────
  const _patchWebGL = (ctx) => {
    const _g = ctx.prototype.getParameter;
    ctx.prototype.getParameter = function (p) {
      if (p === 0x9245) return 'Intel Inc.';
      if (p === 0x9246) return 'Intel(R) UHD Graphics 620';
      return _g.call(this, p);
    };
  };
  _patchWebGL(WebGLRenderingContext);
  if (typeof WebGL2RenderingContext !== 'undefined') _patchWebGL(WebGL2RenderingContext);

  // ── 4. Plugins (only if empty — real Chrome already has PDF plugin) ─────────
  if (navigator.plugins.length === 0) {
    const pd = [
      { name: 'PDF Viewer',                filename: 'internal-pdf-viewer', desc: 'Portable Document Format' },
      { name: 'Chrome PDF Viewer',          filename: 'internal-pdf-viewer', desc: '' },
      { name: 'Chromium PDF Viewer',        filename: 'internal-pdf-viewer', desc: '' },
      { name: 'Microsoft Edge PDF Viewer',  filename: 'internal-pdf-viewer', desc: '' },
      { name: 'WebKit built-in PDF',        filename: 'internal-pdf-viewer', desc: '' }
    ];
    const fl = pd.map((d) => {
      const p = Object.create(Plugin.prototype);
      Object.defineProperties(p, {
        name:        { value: d.name,     enumerable: true },
        filename:    { value: d.filename, enumerable: true },
        description: { value: d.desc,    enumerable: true },
        length:      { value: 0 }
      });
      return p;
    });
    fl.length = pd.length;
    def(navigator, 'plugins',   fl);
    def(navigator, 'mimeTypes', []);
  }

  // ── 5. Navigator identity ───────────────────────────────────────────────────
  def(navigator, 'languages',           Object.freeze(['en-US', 'en']));
  def(navigator, 'platform',            'Win32');
  def(navigator, 'hardwareConcurrency', 8);
  def(navigator, 'deviceMemory',        8);

  // ── 6. Screen geometry ─────────────────────────────────────────────────────
  def(screen,  'width',        1920);  def(screen,  'height',      1080);
  def(screen,  'availWidth',   1920);  def(screen,  'availHeight', 1040);
  def(screen,  'colorDepth',     24);  def(screen,  'pixelDepth',    24);
  def(window,  'outerWidth',   1920);  def(window,  'outerHeight',  1080);
  def(window,  'innerWidth',   1920);  def(window,  'innerHeight',   937);
  def(window,  'devicePixelRatio', 1);
  // Patch Window.prototype for screenX/Y — Chrome marks the window instance
  // non-configurable, so instance-level def() fails silently. Prototype patch wins.
  try {
    Object.defineProperty(Window.prototype, 'screenX',    { get: () => 0, configurable: true, enumerable: true });
    Object.defineProperty(Window.prototype, 'screenLeft', { get: () => 0, configurable: true, enumerable: true });
    Object.defineProperty(Window.prototype, 'screenY',    { get: () => 0, configurable: true, enumerable: true });
    Object.defineProperty(Window.prototype, 'screenTop',  { get: () => 0, configurable: true, enumerable: true });
  } catch (e) {
    def(window, 'screenX', 0); def(window, 'screenLeft', 0);
    def(window, 'screenY', 0); def(window, 'screenTop', 0);
  }

  // ── 7. Permissions API ─────────────────────────────────────────────────────
  if (navigator.permissions) {
    const _q = navigator.permissions.query.bind(navigator.permissions);
    navigator.permissions.query = (p) =>
      p && p.name === 'notifications'
        ? Promise.resolve({ state: 'default', onchange: null })
        : _q(p);
  }

  // ── 8. userActivation ──────────────────────────────────────────────────────
  try {
    if (navigator.userActivation) {
      Object.defineProperty(navigator.userActivation, 'hasBeenActive', { get: () => true });
      Object.defineProperty(navigator.userActivation, 'isActive',      { get: () => true });
    }
  } catch (e) {}

  // ── 9. window.chrome (only if absent — real Chrome already has it) ──────────
  if (!window.chrome) {
    window.chrome = {
      app:       { isInstalled: false },
      runtime:   { id: undefined, connect: () => {}, sendMessage: () => {} },
      loadTimes: function () { return { requestTime: Date.now() / 1000 }; },
      csi:       function () { return { startE: Date.now(), onloadT: Date.now(), pageT: 0, tran: 15 }; }
    };
  }

  // ── 10. navigator.connection (absent on Chrome desktop — add realistic stub) ─
  if (!navigator.connection) {
    try {
      def(navigator, 'connection', {
        rtt: 50, downlink: 10, effectiveType: '4g',
        saveData: false, type: 'ethernet', onchange: null,
        addEventListener: () => {}, removeEventListener: () => {}
      });
    } catch (e) {}
  }

  // ── 11. User-Agent (only if running headless) ──────────────────────────────
  if (navigator.userAgent.includes('HeadlessChrome')) {
    const u = navigator.userAgent.replace('HeadlessChrome', 'Chrome');
    def(navigator, 'userAgent',  u);
    def(navigator, 'appVersion', u.replace('Mozilla/', ''));
  }

  // ── 12. Canvas fingerprint noise ──────────────────────────────────────────
  const _td = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function (t, q) {
    if (this.width <= 200 && this.height <= 50 && this.width > 0 && this.height > 0) {
      const c = this.getContext('2d');
      if (c) {
        const i = c.getImageData(0, 0, 1, 1);
        i.data[0] = i.data[0] ^ 1;
        c.putImageData(i, 0, 0);
      }
    }
    return _td.apply(this, arguments);
  };

  const _gid = CanvasRenderingContext2D.prototype.getImageData;
  CanvasRenderingContext2D.prototype.getImageData = function (x, y, w, h) {
    const d = _gid.call(this, x, y, w, h);
    if (d && d.data.length > 0) { d.data[0] = d.data[0] ^ 1; }
    return d;
  };

  // ── 13. AudioContext fingerprint noise ─────────────────────────────────────
  if (typeof AudioBuffer !== 'undefined') {
    const _gc = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = function (c) {
      const d = _gc.call(this, c);
      if (d && d.length > 0) { d[0] += Math.random() * 0.0001 - 0.00005; }
      return d;
    };
  }

  // ── 14. performance.now() timing noise ────────────────────────────────────
  // VM scheduler overhead creates measurable jitter in timing APIs.
  // ±0.005% noise masks the signal without breaking time-dependent logic.
  const _perfNow = performance.now.bind(performance);
  performance.now = function () {
    return _perfNow() * (1 + (Math.random() - 0.5) * 0.0001);
  };
  if (typeof Performance !== 'undefined') {
    try { Performance.prototype.now = performance.now; } catch (e) {}
  }

  // ── 15. Intl.DateTimeFormat — force America/New_York ──────────────────────
  const _DTF = Intl.DateTimeFormat;
  Intl.DateTimeFormat = function (l, o) {
    o = o || {};
    if (!o.timeZone) o.timeZone = 'America/New_York';
    return new _DTF(l, o);
  };
  Object.assign(Intl.DateTimeFormat, _DTF);
  Intl.DateTimeFormat.prototype = _DTF.prototype;

})();
'@ | Set-Content -Path "$EXT_PATH\spoof.js" -Encoding UTF8
Write-Step "spoof.js v1.2 deployed (prototype webdriver delete+redefine, Window.prototype screenXY, all_frames)"


# ════════════════════════════════════════════════════════════════════════════
# SECTION 6 — Chrome shortcuts
# Updates C:\Tools\chrome-sandbox.lnk and creates a Desktop copy.
# Adds --disable-blink-features=AutomationControlled to the flags.
# ════════════════════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "── Section 6: Chrome shortcuts ──" -ForegroundColor DarkGray

if (Test-Path $CHROME_EXE) {
    $WS = New-Object -ComObject WScript.Shell

    # C:\Tools shortcut
    $lnk = $WS.CreateShortcut($LNK_TOOLS)
    $lnk.TargetPath       = $CHROME_EXE
    $lnk.Arguments        = $CHROME_ARGS
    $lnk.WorkingDirectory = Split-Path $CHROME_EXE
    $lnk.Description      = "CyberHawk EUD Sandbox Chrome"
    $lnk.Save()
    Write-Step "Updated: $LNK_TOOLS"

    # Desktop shortcut
    $dlnk = $WS.CreateShortcut($LNK_DESK)
    $dlnk.TargetPath       = $CHROME_EXE
    $dlnk.Arguments        = $CHROME_ARGS
    $dlnk.WorkingDirectory = Split-Path $CHROME_EXE
    $dlnk.Description      = "CyberHawk EUD Sandbox Chrome"
    $dlnk.Save()
    Write-Step "Created: $LNK_DESK"
} else {
    Write-Warn "Chrome not found at $CHROME_EXE — shortcuts skipped"
}


# ════════════════════════════════════════════════════════════════════════════
# DONE
# ════════════════════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "══════════════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Done " Sandbox evasion setup complete"
Write-Host ""
Write-Host "  Next: Run .\eh-mitm-setup.ps1 for MITM proxy setup"
Write-Host "  Then: Reboot for computer-name change to take effect"
Write-Host "  Investigation browser: use 'CyberHawk Sandbox Chrome' on Desktop"
Write-Host "══════════════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host ""
