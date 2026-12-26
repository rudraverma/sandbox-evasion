/*
 * CyberHawk EUD normaliser — spoof.js v2.0
 * -----------------------------------------------------------------------------
 * PHILOSOPHY CHANGE FROM v1.x (this is the important part — read it):
 *
 *   On a GENUINE Windows host, Chrome already reports genuine values for every
 *   fingerprint signal (navigator.platform, hardwareConcurrency, UA, fonts,
 *   canvas, audio, timezone, window.chrome, plugins, ...). v1.x WRAPPED those
 *   natives and forced fake values. That was both:
 *     - INERT  — branded Chrome 137+ ignores --load-extension, so it never ran, and
 *     - HARMFUL — IF loaded it replaced genuine natives with non-native wrappers,
 *                 added enumerable own-properties on navigator, used per-call
 *                 random canvas/audio noise, forced a timezone that contradicted
 *                 the clock, and claimed 8 cores on a 2-vCPU VM. Every one of
 *                 those is a detector tell (verified against an 8-context
 *                 fingerprint gate: v1.x scored 100+ failures when forced to run).
 *
 *   The correct behaviour on real Windows is to DO NOTHING to genuine signals.
 *   Fix the environment at the OS / hypervisor layer (timezone, GPU, identity),
 *   not with in-page JS. This file therefore defaults to a NO-OP: it only strips
 *   known automation artifacts (cdc_/$cdc_) and otherwise leaves the page alone.
 *
 *   A set of CORRECTLY-IMPLEMENTED spoof primitives is provided below for the
 *   rare case where you must override a signal (e.g. a VM you cannot give a real
 *   GPU). They are OFF by default and gated behind CH_SPOOF.*. When enabled they
 *   are shaped to survive a native-code/own-property/deterministic-noise audit —
 *   but note (see README) that overriding navigator getters and GPU strings is
 *   still detectable by cross-checks (workers, rendered pixels) and should be a
 *   last resort. Prefer a real EUD / real GPU.
 *
 *   A MAIN-world content script CANNOT reach dedicated/shared/service workers.
 *   Any override here applies to the page and iframes only; workers keep the
 *   genuine value, so an override creates a page-vs-worker contradiction. This is
 *   a hard limit of the extension approach and the reason v3 drives via CDP.
 * -----------------------------------------------------------------------------
 */
(function () {
  'use strict';

  // ── Configuration ───────────────────────────────────────────────────────────
  // Everything null/false ⇒ genuine values pass through untouched (recommended on
  // real Windows). Set a value ONLY on an environment where the genuine value is
  // itself a tell AND you accept the residual detection risk documented in README.
  const CH_SPOOF = Object.assign({
    stripAutomationArtifacts: true,   // remove cdc_/$cdc_ globals if a driver left them (safe, genuine Chrome has none)
    webglVendor:   null,              // e.g. 'Google Inc. (Intel)'  — DETECTABLE via worker/WebGPU/rendered pixels
    webglRenderer: null,              // e.g. 'ANGLE (Intel, Intel(R) UHD Graphics ...)' — see README GPU section
    hardwareConcurrency: null,        // e.g. 8 — DETECTABLE, contradicts workers; leave null on real HW
    deviceMemory:  null,              // e.g. 8
    deterministicCanvasNoise: false,  // seeded per-session noise (NOT per-call); only if you need canvas unlinkability
    deterministicAudioNoise:  false
  }, (self.CH_SPOOF_OVERRIDE || {}));

  // ── Undetectable wrapper primitive ───────────────────────────────────────────
  // Wrap a native function so that Function.prototype.toString still reports
  // "[native code]" and .name/.length/own-property shape are preserved. A Proxy's
  // toString/name/length reflect the TARGET (the genuine native), so an audit that
  // calls Function.prototype.toString.call(fn), or checks fn.hasOwnProperty
  // ('toString'|'prototype'), sees exactly what it sees for the untouched native.
  function nativeWrap(orig, applyImpl) {
    return new Proxy(orig, {
      apply(target, thisArg, args) { return applyImpl(target, thisArg, args); }
    });
  }

  // Define a getter on a prototype whose own toString reads as native. Used only
  // when a value override is explicitly enabled. NOTE: a synthetic getter cannot
  // reproduce a native getter's brand-check (throw on foreign `this`); an audit
  // that calls the getter with a foreign receiver can still distinguish it. This
  // is why value overrides are a last resort, not a default.
  function defineNativeGetter(proto, prop, value) {
    const getter = nativeWrap(
      Object.getOwnPropertyDescriptor(Navigator.prototype, 'platform')?.get || function () {},
      () => value
    );
    try {
      Object.defineProperty(proto, prop, { get: getter, configurable: true, enumerable: false });
    } catch (e) { /* non-configurable — leave genuine */ }
  }

  // Deterministic per-session noise: one seed per page load, so repeated reads of
  // the SAME canvas/audio return the SAME result (stable within a session) while
  // differing across sessions. v1.x flipped a bit on every call, so two reads of
  // one canvas disagreed — itself the tell. This is only wired up when enabled.
  const SESSION_SEED = (function () {
    let s = 0; const a = new Uint32Array(1);
    (self.crypto || {}).getRandomValues && self.crypto.getRandomValues(a);
    s = a[0] || (Date.now() >>> 0);
    return s >>> 0;
  })();
  function seededByte(i) { // xorshift-ish, deterministic for a given (seed,i)
    let x = (SESSION_SEED ^ (i * 2654435761)) >>> 0;
    x ^= x << 13; x >>>= 0; x ^= x >> 17; x ^= x << 5; x >>>= 0;
    return x & 1; // 1-LSB perturbation, deterministic per index per session
  }

  // ── 1. Strip automation artifacts (safe; genuine Chrome has none) ────────────
  if (CH_SPOOF.stripAutomationArtifacts) {
    try {
      for (const k of Object.getOwnPropertyNames(self)) {
        if (/^\$?cdc_/.test(k) || /^__(pw|playwright|puppeteer|nightmare)/i.test(k)) {
          try { delete self[k]; } catch (e) {}
        }
      }
    } catch (e) {}
  }
  // navigator.webdriver is deliberately NOT patched: on a normally-launched Chrome
  // it is already false on the prototype getter. Redefining it makes the getter
  // non-native — a tell. Launch without automation flags instead (the PS1 shortcut
  // uses --disable-blink-features=AutomationControlled, which is enough).

  // ── 2. WebGL vendor/renderer (OFF by default) ────────────────────────────────
  // Only patches the two UNMASKED params and leaves everything else genuine. This
  // is still detectable (workers keep the real renderer; WebGPU + rendered pixels
  // reveal the software adapter). Enable only if you understand that.
  if (CH_SPOOF.webglVendor || CH_SPOOF.webglRenderer) {
    const patch = (Ctx) => {
      if (typeof Ctx === 'undefined') return;
      const orig = Ctx.prototype.getParameter;
      Ctx.prototype.getParameter = nativeWrap(orig, (target, thisArg, args) => {
        const p = args[0];
        if (p === 0x9245 && CH_SPOOF.webglVendor)   return CH_SPOOF.webglVendor;
        if (p === 0x9246 && CH_SPOOF.webglRenderer) return CH_SPOOF.webglRenderer;
        return Reflect.apply(target, thisArg, args);
      });
    };
    patch(self.WebGLRenderingContext);
    patch(self.WebGL2RenderingContext);
  }

  // ── 3. Core count / device memory (OFF by default) ───────────────────────────
  // On real hardware the genuine value is correct and agrees with workers. Only
  // override on a VM whose vCPU count is itself a tell — and accept that workers
  // (unreachable from here) will still report the real value.
  if (CH_SPOOF.hardwareConcurrency != null) defineNativeGetter(Navigator.prototype, 'hardwareConcurrency', CH_SPOOF.hardwareConcurrency);
  if (CH_SPOOF.deviceMemory != null)        defineNativeGetter(Navigator.prototype, 'deviceMemory',        CH_SPOOF.deviceMemory);

  // ── 4. Deterministic canvas noise (OFF by default) ───────────────────────────
  if (CH_SPOOF.deterministicCanvasNoise && typeof CanvasRenderingContext2D !== 'undefined') {
    const origGID = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = nativeWrap(origGID, (target, thisArg, args) => {
      const d = Reflect.apply(target, thisArg, args);
      // perturb deterministically: same pixels in → same perturbation out, per session
      for (let i = 0; i < d.data.length; i += 4) d.data[i] ^= seededByte(i);
      return d;
    });
  }

  // ── 5. Deterministic audio noise (OFF by default) ────────────────────────────
  if (CH_SPOOF.deterministicAudioNoise && typeof AudioBuffer !== 'undefined') {
    const origGCD = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = nativeWrap(origGCD, (target, thisArg, args) => {
      const d = Reflect.apply(target, thisArg, args);
      // stable per-session offset, not per-call random
      if (d && d.length) { const e = (SESSION_SEED % 1000) / 1e9; d[0] = d[0] + (d[0] === 0 ? e : d[0] * e); }
      return d;
    });
  }

  // NOTE on the following v1.x patches, now REMOVED (genuine on real Windows,
  // harmful if forced):
  //   - navigator.platform / languages override   → genuine Win32 / en-US already
  //   - plugins / mimeTypes stub                   → genuine 5-plugin PluginArray already
  //   - screen / window geometry override          → genuine headful window already
  //   - navigator.connection stub                  → Chrome exposes NetworkInformation natively
  //   - window.chrome stub                          → genuine {app,csi,loadTimes} already
  //   - HeadlessChrome UA rewrite                   → launch headful; no HeadlessChrome token
  //   - performance.now jitter                      → injected a timing signal; removed
  //   - Intl.DateTimeFormat timezone force          → set the OS clock to the egress zone instead
  //                                                    (eh-sandbox-evasion.ps1 does this)
})();
