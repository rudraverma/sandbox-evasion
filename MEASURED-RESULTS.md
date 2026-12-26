# MEASURED RESULTS — EUD fidelity gate, before vs after

**Date:** 2026-12-27 · **Target:** a VMware Windows VM (build 17763-era runtime), Google Chrome
**159.0.8154.113**, 2 vCPU, paravirtual **VMware SVGA 3D** GPU. **Method:** an 8-context fingerprint
harness (page + same-origin iframe + cross-origin iframe + srcdoc iframe + dedicated/blob/shared/
service worker) served on loopback; Chrome launched **headful** (real interactive session) with the
exact sandbox shortcut flags; all 8 contexts scored by a machine gate (`check.mjs`). Labels:
**MEASURED** = run on the box today; **REASONED** = inference.

> This file is generic by design (public repo). Host-specific values (IP, hostname, exact commands,
> revert steps) live in a local, git-ignored change log, not here.

---

## Gate result — before vs after

| Gate signal (per 8 contexts) | BEFORE (as-deployed v1.2) | AFTER (this toolkit v2.0) |
|---|---|---|
| **Verdict** | **FAIL — 19** | **FAIL — 8 (GPU only)** |
| `gpu-soft` (software/virtual WebGL renderer) | FAIL ×8 — `ANGLE (Microsoft, Microsoft Basic Render Driver … Direct3D11)` | **FAIL ×8 — unchanged (hard wall)** |
| `tz-egress` (clock zone vs egress country) | FAIL ×8 — clock `America/New_York`, egress NZ | **PASS** — clock set to egress zone |
| cross-origin iframe `uaData`/`deviceMemory` | FAIL ×3 — harness used an insecure cross-origin¹ | **PASS** — harness fixed to a secure cross-origin |
| `tamper` (non-native source / own-props / stack) | PASS (0) — extension **inert**² | PASS (0) |
| `navigator.webdriver` | PASS (`false`, page + workers) | PASS |
| `navigator.platform` page vs workers | PASS (`Win32` everywhere — genuine Windows) | PASS |
| UA / UA-CH (JS vs HTTP header) | PASS (genuine Chrome 159, no `HeadlessChrome`) | PASS |
| fonts (win/mac/linux) | PASS (9 / 0 / 0 — genuine Windows fonts) | PASS |
| canvas / audio stability | PASS (genuine, stable) | PASS |
| `window.chrome` / plugins / codecs / Widevine | PASS (genuine `{app,csi,loadTimes}`, 5 plugins, H.264+AAC, Widevine) | PASS |
| screen / browser-UI (headful) | PASS (real headful window, toolbar height present) | PASS |
| **Warnings** (recorded, not failures) | `devices` (no media devices), `webgpu` (no adapter — follows from software GPU), `tls` (JA4 not captured by the loopback harness) | same |

¹ The 3 `iframe_cross` fails were a **harness artifact**, not a device property: the cross-origin
iframe was served from a non-secure origin, which strips `navigator.userAgentData` and
`deviceMemory` (secure-context-only). Fixing the harness to a secure cross-origin cleared them. On a
real investigation the main page is the HTTPS target, so this never arises.

² **The EUD extension was confirmed INERT** (0 tamper in every context): branded Chrome 159 ignores
`--load-extension`, so `spoof.js` never ran — exactly as expected. Had it run, v1.2 would have *added*
~100 failures. This is why v2.0 defaults to a no-op.

---

## What was fixed (and how it maps to the repo)

| Fix | Gate signal cleared | Repo change |
|---|---|---|
| Set OS clock/timezone to the egress country | `tz-egress` ×8 | `eh-sandbox-evasion.ps1` §1 (`-EgressTimeZone`) |
| Desktop OS identity (ProductName/EditionID off "Server … Evaluation") | OS-identity tell (not a gate signal, but cross-checked by kits) | `eh-sandbox-evasion.ps1` §2 |
| VMware (+VBox) artifact + service-name masking | VM-artifact tells | `eh-sandbox-evasion.ps1` §3 |
| Extension rewritten to a no-op; removed every genuine-signal override | keeps `tamper` at 0 if/when it loads | `chrome-extension/spoof.js` v2.0, `manifest.json` |
| TLS caveat (mitmproxy replaces Chrome's JA4) | — (documented liability) | `eh-mitm-setup.ps1` header |

## Residual failure: the GPU (the only one)

After the fixes, the gate's **sole** remaining failure is `gpu-soft`. MEASURED:

- WebGL renderer = `ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 …)` —
  i.e. **software WARP**. WebGPU reports vendor `microsoft` / arch `warp`.
- `--ignore-gpu-blocklist --enable-gpu-rasterization` did **not** change it (still WARP).
- `dxdiag` shows the VMware SVGA 3D adapter *advertises* D3D feature levels up to 12_1 (DDI 12,
  WDDM 1.3), but Chrome's ANGLE will not use the paravirtual driver → software only.

**Verdict:** with everything else genuine, **the virtual GPU alone fails the gate.** No
script/flag/JS change produces a hardware GPU, and spoofing the WebGL string is detectable
(workers + WebGPU + rendered pixels contradict the claim) and cannot reach workers — so it is **not**
a real pass and is left off by default.

### GPU passthrough feasibility (REASONED — hypervisor not reconfigured)

- The VM currently exposes only the paravirtual **VMware SVGA 3D** adapter → no GPU passthrough is
  configured today.
- A real GPU requires either **DirectPath I/O / PCI passthrough** of a physical GPU on the ESXi host
  (needs a discrete GPU installed in the host + VT-d/IOMMU), or **NVIDIA vGPU** (a GRID-capable card +
  licensing). Either presents Chrome with a genuine hardware renderer string (and real rendered pixels).
- If the hypervisor host has **no discrete GPU** (typical for a commodity lab server), passthrough is
  not possible without adding hardware. In that case the realistic path to Windows-GPU fidelity is a
  **small physical Windows 11 PC** with a real GPU on the investigation VLAN (matches the v3 research
  recommendation). This assessment did not reconfigure or log into the hypervisor.

## Headline

**After this toolkit, the VM presents as a genuine Windows EUD on every gate signal except the GPU.**
The GPU is a VM/software-rendering hard wall that only a real GPU (passthrough/vGPU or a physical PC)
can clear; it is **the only remaining gate failure.**
