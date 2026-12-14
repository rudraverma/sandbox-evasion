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
