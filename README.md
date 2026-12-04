# 🛡️ Proctor Shield (v7.0.0)

Automatic background userscript and web status runner built to restore native text selection, neutralize client-side proctoring locks, and filter violation telemetry across desktop and mobile browsers.

**Live Setup & Status Page:** [https://bagiwjordan-olsen.github.io/exam2.0/](https://bagiwjordan-olsen.github.io/exam2.0/)

---

## ✨ Features

* **CSP-Proof Execution:** Runs from the userscript manager's extension context (`unsafeWindow` + `GM_addStyle`) to bypass strict `Content-Security-Policy` headers on PHP portals.
* **PC & Mobile Edge Selection Unlock:** Forces `user-select: text !important`, `touch-action: auto !important`, and `cursor: text !important` across standard DOM elements, iframes, and Shadow DOM roots while neutralizing `Selection.prototype` clearing loops.
* **Capture-Phase Event Shield:** Intercepts `selectstart`, `copy`, `cut`, `paste`, `contextmenu`, and `dragstart` at the capture phase before page scripts can block them.
* **Telemetry & Submission Filtering:** Drops standalone violation logging requests (`fetch`, `XMLHttpRequest`, `navigator.sendBeacon`) with synthetic `200 OK` responses and resets hidden violation/strike fields to `0` during form or AJAX exam submissions while leaving answers untouched.
* **Stealth `[native code]` Masking:** Masks overridden browser APIs via `Function.prototype.toString` and `getComputedStyle` proxies to pass client-side integrity checks.
* **Background Heartbeat Keeper:** Replays legitimate session keepalive pings using a background Web Worker timer so inactive tabs do not trigger timeout flags.
* **15 Violation Categories Countered:** Covers tab/app switching (`visibilitychange`, `blur`, `focusout`), cursor exits (`mouseleave`), mobile edge/multi-finger gestures, fullscreen/pointer-lock exits, split-screen/DevTools resizing, multi-monitor detection (`screen.isExtended`), multi-tab `BroadcastChannel` checks, screen rotation, print shortcuts, and audio/media `devicechange` events.

---

## 📂 Repository Structure

```text
├── index.html                  # Status checker dashboard & one-click script installer/copier
├── counter-anticheat.user.js   # Tampermonkey / Violentmonkey / Userscripts background script (v7.0.0)
└── README.md                   # Documentation and installation guide
```

---

## 🚀 Installation & Setup

### 1. Install a Userscript Manager
* **PC (Chrome / Edge / Brave):** Install **Tampermonkey** or **Violentmonkey**. Open `edge://extensions` or `chrome://extensions` → **Details** → enable **Allow User Scripts** and set **Site access** to **On all sites**.
* **Android (Microsoft Edge / Firefox):** Install **Tampermonkey** from the browser's Add-ons/Extensions menu and allow it to run on all sites.
* **iOS (Safari):** Install the **Userscripts** app from the App Store and enable it in **Settings → Safari → Extensions**.

### 2. Add the Script
1. Open .
2. Tap **Install Background Script (v7.0)**.
3. If your browser displays raw code instead of an install prompt, tap **Copy Script Code (Manual Paste)**, open your extension's **Dashboard → Create a new script (`+`)**, paste the code, and press **Save** (`Ctrl+S`).

### 3. Verify Activation
1. Refresh the setup page—the status banner will turn green and display **`Background Shield: ACTIVE (v7.0.0)`**.
2. Open your exam portal and verify that the Tampermonkey extension icon shows a **`1`** badge, confirming the script is active on that domain.

---

## 🔧 Troubleshooting

* **Script shows `ACTIVE` on GitHub Pages but text selection still fails on the exam site:**
  * Confirm you are running **v7.0.0** (earlier versions using `@inject-into page` can be blocked by portal CSP headers).
  * Check your extension's **Site access** setting in `edge://extensions` or `chrome://extensions` and ensure it is set to **On all sites** rather than *On click*.
* **Exam submission URL contains `proctor` or `flag`:**
  * If your portal's legitimate answer-submission path contains the word `proctor` or `flag` in its URL, open `counter-anticheat.user.js` in Tampermonkey and remove `proctor|` or `flag|` from `VIOLATION_ENDPOINT_RE`.
