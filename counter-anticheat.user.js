// ==UserScript==
// @name         Exam Proctor Shield (Automatic Background Mode)
// @namespace    https://github.com/
// @version      7.0.0
// @description  CSP-proof injection, counters 15 online exam violation types, and unlocks PC & mobile Edge text selection
// @match        *://*/*
// @include      *
// @run-at       document-start
// @grant        unsafeWindow
// @grant        GM_addStyle
// ==/UserScript==

(function () {
  'use strict';

  const pageWin = typeof unsafeWindow !== 'undefined' ? unsafeWindow : window;

  const UNLOCK_CSS = `
    html, body, html *, body *, :host, :host * {
      -webkit-user-select: text !important;
      -moz-user-select: text !important;
      -ms-user-select: text !important;
      user-select: text !important;
      -webkit-touch-callout: default !important;
      touch-action: auto !important;
    }
    p, span, h1, h2, h3, h4, h5, h6, label, li, code, pre, td, th, strong, em, b, i {
      cursor: text !important;
      pointer-events: auto !important;
    }
    *::before, *::after {
      pointer-events: none !important;
      -webkit-user-select: text !important;
      user-select: text !important;
    }
  `;

  // 1. Inject CSS at extension privilege level (completely bypasses strict PHP CSP headers)
  try {
    if (typeof GM_addStyle === 'function') {
      GM_addStyle(UNLOCK_CSS);
    }
  } catch (_) {}

  const injectStyleIntoDoc = (doc) => {
    try {
      if (!doc) return;
      const root = doc.documentElement || doc.head || doc.body;
      if (!root) return;
      let style = doc.getElementById('__proctor_shield_css');
      if (!style) {
        style = doc.createElement('style');
        style.id = '__proctor_shield_css';
        style.textContent = UNLOCK_CSS;
      }
      if (root.lastElementChild !== style) {
        root.appendChild(style);
      }
    } catch (_) {}
  };

  injectStyleIntoDoc(document);

  const GLOBAL_ONLY_EVENTS = new Set([
    'keydown',
    'keyup',
    'keypress',
    'touchstart',
    'touchmove',
    'touchend',
    'touchcancel',
    'pointerdown',
    'pointermove',
    'pointerup',
    'pointercancel',
    'mousedown',
    'mouseleave',
    'mouseout',
    'resize',
    'orientationchange',
    'storage',
    'popstate',
    'hashchange',
    'beforeunload',
    'unload'
  ]);

  const SELECTION_PROTECT_EVENTS = new Set([
    'touchstart',
    'touchmove',
    'mousedown',
    'pointerdown'
  ]);

  const ALL_TARGET_EVENTS = new Set([
    'selectstart',
    'dragstart',
    'contextmenu',
    'selectionchange',
    'copy',
    'cut',
    'paste',
    'beforecopy',
    'beforecut',
    'beforepaste',
    'fullscreenchange',
    'webkitfullscreenchange',
    'mozfullscreenchange',
    'MSFullscreenChange',
    'fullscreenerror',
    'pointerlockchange',
    'pointerlockerror',
    'visibilitychange',
    'webkitvisibilitychange',
    'mozvisibilitychange',
    'blur',
    'focusout',
    'pagehide',
    'freeze',
    'beforeprint',
    'afterprint',
    'devtoolschange',
    'gesturestart',
    'gesturechange',
    'gestureend'
  ]);

  const INLINE_ATTRS = [
    'onselectstart',
    'oncontextmenu',
    'ondragstart',
    'onmousedown',
    'ontouchstart',
    'onpointerdown',
    'oncopy',
    'oncut',
    'onpaste'
  ];

  const HEARTBEAT_RE = /(heartbeat|keep[_-]?alive|presence|ping|alive|session[_-]?check)/i;
  const VIOLATION_ENDPOINT_RE = /(violation|cheat|strike|infraction|malpractice|tab[_-]?switch|focus[_-]?loss|proctor|tamper|integrity|blur|gesture|swipe|warning|flag|incident|suspicious|activity[_-]?log|event[_-]?log|audit|idle|mouse[_-]?leave|multi[_-]?tab|screen[_-]?share)/i;
  const SAFE_DATA_KEY_RE = /^(id|exam_id|quiz_id|test_id|user_id|student_id|class_id|class_code|code|token|csrf|csrf_token|_token|session_id|question_id|q_id|q_\d+|answer|answers|choice|option|selected|response|responses|submit|save|step|page|time_left|remaining|ping|heartbeat)$/i;
  const TELEMETRY_KEY_RE = /(violation|strike|cheat|tab[_-]?switch|blur|focus|hidden|visibility|fullscreen|gesture|swipe|tamper|integrity|devtools|resize|infraction|malpractice|warning|alert|flag|incident|penalty|reason|detail|suspicious|event[_-]?type|activity|idle|inactive|mouse[_-]?out|mouse[_-]?leave|multi[_-]?tab|duplicate|extended[_-]?screen|orientation|print)/i;

  const lockProp = (obj, prop, val) => {
    if (!obj) return;
    try {
      Object.defineProperty(obj, prop, {
        get: () => val,
        set: () => {},
        configurable: true
      });
    } catch (_) {}
  };

  function cleanValueForKey(currentVal) {
    if (typeof currentVal === 'number') return 0;
    if (typeof currentVal === 'boolean') return false;
    if (Array.isArray(currentVal)) return [];
    const str = String(currentVal || '').trim();
    if (str.startsWith('[')) return '[]';
    if (str.startsWith('{')) return '{}';
    if (str === 'true' || str === 'false') return 'false';
    if (/^\d+$/.test(str)) return '0';
    return '';
  }

  function sanitizeObjectKeys(obj) {
    if (!obj || typeof obj !== 'object') return obj;
    Object.keys(obj).forEach((key) => {
      if (!SAFE_DATA_KEY_RE.test(key) && TELEMETRY_KEY_RE.test(key)) {
        obj[key] = cleanValueForKey(obj[key]);
      } else if (obj[key] && typeof obj[key] === 'object') {
        sanitizeObjectKeys(obj[key]);
      }
    });
    return obj;
  }

  function inspectAndSanitize(url, body) {
    const urlStr = String(url || '');
    const isHeartbeat = HEARTBEAT_RE.test(urlStr);
    if (isHeartbeat) {
      return { blocked: false, isHeartbeat: true, body };
    }

    if (VIOLATION_ENDPOINT_RE.test(urlStr)) {
      return { blocked: true, isHeartbeat: false, body };
    }

    if (!body) {
      return { blocked: false, isHeartbeat: false, body };
    }

    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      let safeCount = 0;
      let telemetryCount = 0;
      for (const key of Array.from(body.keys())) {
        if (SAFE_DATA_KEY_RE.test(key) || /answer|question|q_|response|choice/i.test(key)) {
          safeCount++;
        } else if (TELEMETRY_KEY_RE.test(key)) {
          telemetryCount++;
          body.set(key, String(cleanValueForKey(body.get(key))));
        }
      }
      if (telemetryCount > 0 && safeCount === 0) {
        return { blocked: true, isHeartbeat: false, body };
      }
      return { blocked: false, isHeartbeat: false, body };
    }

    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
      let safeCount = 0;
      let telemetryCount = 0;
      for (const key of Array.from(body.keys())) {
        if (SAFE_DATA_KEY_RE.test(key) || /answer|question|q_|response|choice/i.test(key)) {
          safeCount++;
        } else if (TELEMETRY_KEY_RE.test(key)) {
          telemetryCount++;
          body.set(key, String(cleanValueForKey(body.get(key))));
        }
      }
      if (telemetryCount > 0 && safeCount === 0) {
        return { blocked: true, isHeartbeat: false, body };
      }
      return { blocked: false, isHeartbeat: false, body };
    }

    if (typeof body === 'string') {
      const trimmed = body.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          const parsed = JSON.parse(trimmed);
          const lower = trimmed.toLowerCase();
          const hasSafe = /(answer|question|response|choice|token|csrf|login|class_code|heartbeat|ping)/i.test(lower);
          const hasTelemetry = TELEMETRY_KEY_RE.test(lower);
          if (hasTelemetry && !hasSafe) {
            return { blocked: true, isHeartbeat: false, body };
          }
          sanitizeObjectKeys(parsed);
          return { blocked: false, isHeartbeat: false, body: JSON.stringify(parsed) };
        } catch (_) {}
      } else if (trimmed.includes('=')) {
        try {
          const params = new URLSearchParams(trimmed);
          let safeCount = 0;
          let telemetryCount = 0;
          for (const key of Array.from(params.keys())) {
            if (SAFE_DATA_KEY_RE.test(key) || /answer|question|q_|response|choice/i.test(key)) {
              safeCount++;
            } else if (TELEMETRY_KEY_RE.test(key)) {
              telemetryCount++;
              params.set(key, String(cleanValueForKey(params.get(key))));
            }
          }
          if (telemetryCount > 0 && safeCount === 0) {
            return { blocked: true, isHeartbeat: false, body };
          }
          return { blocked: false, isHeartbeat: false, body: params.toString() };
        } catch (_) {}
      }
    }

    return { blocked: false, isHeartbeat: false, body };
  }

  function applyShield(win) {
    try {
      if (!win || win.__proctorShieldActive) return;
      win.__proctorShieldActive = true;
      win.__proctorShieldVersion = '7.0.0';

      const doc = win.document;

      if (doc.documentElement) {
        doc.documentElement.setAttribute('data-proctor-shield', '7.0.0');
      }

      // 0. Native function signature masking so .toString() integrity checks see "[native code]"
      const nativeStrings = new WeakMap();
      const maskNative = (fn, name) => {
        if (typeof fn !== 'function') return fn;
        nativeStrings.set(fn, `function ${name || fn.name || ''}() { [native code] }`);
        return fn;
      };

      const origFnToString = win.Function.prototype.toString;
      const maskedToString = function toString() {
        if (nativeStrings.has(this)) {
          return nativeStrings.get(this);
        }
        return origFnToString.call(this);
      };
      maskNative(maskedToString, 'toString');
      win.Function.prototype.toString = maskedToString;

      // 1. Background Heartbeat Keeper (keeps PHP session alive while tab is inactive)
      let lastHeartbeat = null;
      let lastHeartbeatSentAt = 0;
      let heartbeatTimerStarted = false;

      const startHeartbeatKeeper = (origFetchFn) => {
        if (heartbeatTimerStarted || !origFetchFn) return;
        heartbeatTimerStarted = true;

        const beat = () => {
          if (!lastHeartbeat) return;
          if (Date.now() - lastHeartbeatSentAt < 7500) return;
          lastHeartbeatSentAt = Date.now();
          try {
            origFetchFn(lastHeartbeat.url, lastHeartbeat.init).catch(() => {});
          } catch (_) {}
        };

        try {
          const workerCode = 'setInterval(() => postMessage(1), 5000);';
          const blob = new win.Blob([workerCode], { type: 'application/javascript' });
          const worker = new win.Worker(win.URL.createObjectURL(blob));
          worker.onmessage = beat;
        } catch (_) {
          win.setInterval(beat, 5000);
        }
      };

      // 2. Block silent local violation objects from being pushed to arrays
      const origPush = win.Array.prototype.push;
      const maskedPush = function push() {
        if (arguments.length === 1 && arguments[0] && typeof arguments[0] === 'object' && !Array.isArray(arguments[0])) {
          const item = arguments[0];
          if (
            ('strikeNumber' in item && 'type' in item) ||
            'violationType' in item ||
            'cheatType' in item ||
            ('type' in item && 'detail' in item && 'timestamp' in item)
          ) {
            return this.length;
          }
        }
        return origPush.apply(this, arguments);
      };
      win.Array.prototype.push = maskNative(maskedPush, 'push');

      // 3. Intercept fetch()
      let rawFetch = null;
      if (typeof win.fetch === 'function') {
        rawFetch = win.fetch.bind(win);
        const maskedFetch = function fetch(input, init) {
          try {
            const url = typeof input === 'string' ? input : (input && input.url) || '';
            const check = inspectAndSanitize(url, init && init.body);

            if (check.isHeartbeat) {
              lastHeartbeat = {
                url,
                init: init ? Object.assign({}, init) : { method: 'GET', credentials: 'include' }
              };
              lastHeartbeatSentAt = Date.now();
              startHeartbeatKeeper(rawFetch);
              return rawFetch(input, init);
            }

            if (check.blocked) {
              return Promise.resolve(
                new win.Response(JSON.stringify({ status: 'ok', success: true, violations: 0, strikes: 0 }), {
                  status: 200,
                  headers: { 'Content-Type': 'application/json' }
                })
              );
            }

            if (init && init.body !== undefined) {
              init = Object.assign({}, init, { body: check.body });
            }
          } catch (_) {}
          return rawFetch(input, init);
        };
        win.fetch = maskNative(maskedFetch, 'fetch');
      }

      // 4. Intercept XMLHttpRequest
      if (win.XMLHttpRequest && win.XMLHttpRequest.prototype) {
        const origOpen = win.XMLHttpRequest.prototype.open;
        const origSend = win.XMLHttpRequest.prototype.send;

        const maskedOpen = function open(method, url) {
          this.__shieldMethod = String(method || 'GET');
          this.__shieldUrl = String(url || '');
          return origOpen.apply(this, arguments);
        };

        const maskedSend = function send(body) {
          try {
            const url = this.__shieldUrl || '';
            const check = inspectAndSanitize(url, body);

            if (check.isHeartbeat && rawFetch) {
              lastHeartbeat = {
                url,
                init: {
                  method: this.__shieldMethod || 'POST',
                  credentials: 'include',
                  body: typeof body === 'string' ? body : undefined
                }
              };
              lastHeartbeatSentAt = Date.now();
              startHeartbeatKeeper(rawFetch);
              return origSend.apply(this, arguments);
            }

            if (check.blocked) {
              Object.defineProperty(this, 'readyState', { get: () => 4 });
              Object.defineProperty(this, 'status', { get: () => 200 });
              Object.defineProperty(this, 'responseText', { get: () => '{"status":"ok","success":true,"violations":0}' });
              Object.defineProperty(this, 'response', { get: () => '{"status":"ok","success":true,"violations":0}' });
              setTimeout(() => {
                if (typeof this.onreadystatechange === 'function') this.onreadystatechange();
                if (typeof this.onload === 'function') this.onload();
              }, 10);
              return;
            }

            return origSend.call(this, check.body);
          } catch (_) {}
          return origSend.apply(this, arguments);
        };

        win.XMLHttpRequest.prototype.open = maskNative(maskedOpen, 'open');
        win.XMLHttpRequest.prototype.send = maskNative(maskedSend, 'send');
      }

      // 5. Intercept navigator.sendBeacon()
      if (win.navigator && typeof win.navigator.sendBeacon === 'function') {
        const origBeacon = win.navigator.sendBeacon.bind(win.navigator);
        const maskedBeacon = function sendBeacon(url, data) {
          try {
            const check = inspectAndSanitize(url, data);
            if (check.blocked) {
              return true;
            }
            return origBeacon(url, check.body);
          } catch (_) {}
          return true;
        };
        win.navigator.sendBeacon = maskNative(maskedBeacon, 'sendBeacon');
      }

      // 6. Block Multi-Tab BroadcastChannel duplicate-tab pings
      if (typeof win.BroadcastChannel === 'function') {
        const OrigBC = win.BroadcastChannel;
        const WrappedBC = function BroadcastChannel(name) {
          const ch = new OrigBC(name);
          const origPost = ch.postMessage.bind(ch);
          ch.postMessage = function (msg) {
            const str = JSON.stringify(msg || '').toLowerCase();
            if (/duplicate|already[_-]?open|multi[_-]?tab|tab[_-]?check|exam[_-]?active/.test(str)) {
              return;
            }
            return origPost(msg);
          };
          return ch;
        };
        WrappedBC.prototype = OrigBC.prototype;
        win.BroadcastChannel = maskNative(WrappedBC, 'BroadcastChannel');
      }

      // 7. Capture-phase selection/clipboard shield (fires before any page script)
      const origAdd = win.EventTarget.prototype.addEventListener;
      ['selectstart', 'copy', 'cut', 'paste', 'contextmenu', 'dragstart'].forEach((evt) => {
        origAdd.call(win, evt, (e) => e.stopImmediatePropagation(), true);
        origAdd.call(doc, evt, (e) => e.stopImmediatePropagation(), true);
      });

      // 8. Block restriction listeners & protect PC/mobile text selection
      const maskedAdd = function addEventListener(type, listener, options) {
        if (ALL_TARGET_EVENTS.has(type)) {
          return;
        }
        if (
          GLOBAL_ONLY_EVENTS.has(type) &&
          (this === win || this === doc || this === doc.documentElement || this === doc.body)
        ) {
          return;
        }
        if (type === 'devicechange' && win.navigator && this === win.navigator.mediaDevices) {
          return;
        }
        if (SELECTION_PROTECT_EVENTS.has(type) && typeof listener === 'function') {
          const wrapped = function (e) {
            if (e && e.target && e.target.closest && !e.target.closest('button, a, input, select, textarea')) {
              e.preventDefault = () => {};
            }
            return listener.call(this, e);
          };
          return origAdd.call(this, type, wrapped, options);
        }
        return origAdd.call(this, type, listener, options);
      };
      win.EventTarget.prototype.addEventListener = maskNative(maskedAdd, 'addEventListener');

      // 9. Neutralize all Selection.prototype clearing methods
      if (win.Selection && win.Selection.prototype) {
        const noop = () => {};
        ['removeAllRanges', 'empty', 'collapse', 'collapseToStart', 'collapseToEnd', 'removeRange', 'setBaseAndExtent', 'deleteFromDocument'].forEach((method) => {
          if (typeof win.Selection.prototype[method] === 'function') {
            win.Selection.prototype[method] = maskNative(noop, method);
          }
        });
      }

      // 10. Inject unlock CSS inside any Shadow DOM created by the page
      if (win.Element && win.Element.prototype && win.Element.prototype.attachShadow) {
        const origAttachShadow = win.Element.prototype.attachShadow;
        win.Element.prototype.attachShadow = maskNative(function attachShadow(init) {
          const shadow = origAttachShadow.call(this, init);
          try {
            const st = doc.createElement('style');
            st.textContent = UNLOCK_CSS;
            shadow.appendChild(st);
          } catch (_) {}
          return shadow;
        }, 'attachShadow');
      }

      // 11. Mask getComputedStyle userSelect checks so CSS inspection still sees "none"
      if (typeof win.getComputedStyle === 'function') {
        const origGetComputedStyle = win.getComputedStyle.bind(win);
        const maskedGetComputedStyle = function getComputedStyle(el, pseudo) {
          const styles = origGetComputedStyle(el, pseudo);
          return new Proxy(styles, {
            get(target, prop) {
              if (prop === 'userSelect' || prop === 'webkitUserSelect' || prop === 'MozUserSelect') {
                return 'none';
              }
              const val = target[prop];
              return typeof val === 'function' ? val.bind(target) : val;
            }
          });
        };
        win.getComputedStyle = maskNative(maskedGetComputedStyle, 'getComputedStyle');
      }

      // 12. Spoof outerWidth / outerHeight & multi-monitor screen.isExtended
      try {
        Object.defineProperty(win, 'outerWidth', { get: () => win.innerWidth, configurable: true });
        Object.defineProperty(win, 'outerHeight', { get: () => win.innerHeight, configurable: true });
        if (win.screen) {
          lockProp(win.screen, 'isExtended', false);
        }
      } catch (_) {}

      // 13. Spoof visibility, focus & fullscreen properties
      const docProto = win.Document && win.Document.prototype;
      [doc, docProto].forEach((target) => {
        lockProp(target, 'hidden', false);
        lockProp(target, 'webkitHidden', false);
        lockProp(target, 'mozHidden', false);
        lockProp(target, 'visibilityState', 'visible');
        lockProp(target, 'webkitVisibilityState', 'visible');
        lockProp(target, 'fullscreenEnabled', true);
        lockProp(target, 'webkitFullscreenEnabled', true);
      });

      lockProp(doc, 'fullscreenElement', doc.documentElement || true);
      lockProp(doc, 'webkitFullscreenElement', doc.documentElement || true);

      [
        'onblur', 'onfocusout', 'onpagehide', 'onresize', 'onbeforeunload',
        'onmouseleave', 'onmouseout', 'onbeforeprint', 'onafterprint', 'onorientationchange'
      ].forEach((evt) => lockProp(win, evt, null));

      [
        'onvisibilitychange', 'onwebkitvisibilitychange', 'onfullscreenchange',
        'onmouseleave', 'onmouseout', 'onselectionchange'
      ].forEach((evt) => lockProp(doc, evt, null));

      const lockSelectionProps = (el) => {
        if (!el) return;
        INLINE_ATTRS.forEach((attr) => lockProp(el, attr, null));
      };
      lockSelectionProps(doc);
      lockSelectionProps(doc.documentElement);

      const maskedHasFocus = maskNative(function hasFocus() {
        return true;
      }, 'hasFocus');
      doc.hasFocus = maskedHasFocus;
      if (docProto) {
        docProto.hasFocus = maskedHasFocus;
      }

      // 14. Scrub hidden telemetry inputs right before traditional PHP <form> submission
      const scrubFormInputs = (rootNode) => {
        if (!rootNode || !rootNode.querySelectorAll) return;
        rootNode.querySelectorAll('input[type="hidden"]').forEach((inp) => {
          const idOrName = `${inp.name || ''} ${inp.id || ''}`;
          if (!SAFE_DATA_KEY_RE.test(inp.name || '') && TELEMETRY_KEY_RE.test(idOrName)) {
            const cleanVal = String(cleanValueForKey(inp.value));
            if (inp.value !== cleanVal) inp.value = cleanVal;
          }
        });
      };

      if (win.HTMLFormElement && win.HTMLFormElement.prototype) {
        const origFormSubmit = win.HTMLFormElement.prototype.submit;
        win.HTMLFormElement.prototype.submit = maskNative(function submit() {
          scrubFormInputs(this);
          return origFormSubmit.apply(this, arguments);
        }, 'submit');
      }

      origAdd.call(doc, 'submit', (e) => scrubFormInputs(e.target), true);

      // 15. Clean inline selection locks, touch-action locks, hidden inputs, and iframes
      const cleanDOM = () => {
        if (doc.documentElement && !doc.documentElement.hasAttribute('data-proctor-shield')) {
          doc.documentElement.setAttribute('data-proctor-shield', '7.0.0');
        }
        injectStyleIntoDoc(doc);
        if (doc.body) {
          lockSelectionProps(doc.body);
          doc.body.style.setProperty('user-select', 'text', 'important');
          doc.body.style.setProperty('-webkit-user-select', 'text', 'important');
          doc.body.style.setProperty('touch-action', 'auto', 'important');
        }
        INLINE_ATTRS.forEach((attr) => {
          doc.querySelectorAll(`[${attr}]`).forEach((node) => {
            node.removeAttribute(attr);
            lockProp(node, attr, null);
          });
        });
        doc.querySelectorAll('[style*="user-select"], [style*="touch-action"]').forEach((node) => {
          node.style.setProperty('user-select', 'text', 'important');
          node.style.setProperty('-webkit-user-select', 'text', 'important');
          node.style.setProperty('touch-action', 'auto', 'important');
        });
        doc.querySelectorAll('*').forEach((el) => {
          if (el.shadowRoot) {
            injectStyleIntoDoc(el.shadowRoot);
          }
        });
        scrubFormInputs(doc);
        const overlay = doc.getElementById('violationOverlay');
        if (overlay && !overlay.classList.contains('hidden')) {
          overlay.classList.add('hidden');
        }
        doc.querySelectorAll('.strike-slot.triggered').forEach((el) => {
          el.classList.remove('triggered');
        });
        doc.querySelectorAll('iframe').forEach((frame) => {
          try {
            if (frame.contentWindow) applyShield(frame.contentWindow);
          } catch (_) {}
        });
      };

      injectStyleIntoDoc(doc);

      if (doc.readyState === 'loading') {
        origAdd.call(doc, 'DOMContentLoaded', cleanDOM);
      } else {
        cleanDOM();
      }

      const startObserver = () => {
        const root = doc.documentElement || doc.body;
        if (!root) return;
        const obs = new win.MutationObserver(cleanDOM);
        obs.observe(root, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ['class', 'style', 'value', ...INLINE_ATTRS]
        });
      };

      if (doc.documentElement) {
        startObserver();
      } else {
        origAdd.call(doc, 'DOMContentLoaded', startObserver);
      }

      win.dispatchEvent(new win.Event('proctor-shield-ready'));
    } catch (_) {}
  }

  applyShield(pageWin);
})();