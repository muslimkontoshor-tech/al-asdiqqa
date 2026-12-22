/* আল আছদিক্বা / Al Asdiqqa / الأصدقاء — activation gate (shared by both APKs).
   window.APP_CONFIG is set inline in index.html before this script:
   { app: "game"|"madrasa", titleBn, priceBn, target: "game.html"|"madrasa/index.html", freeTrial: bool }
   SERVER_URL comes from assets/activation-config.json (read via the native
   bridge in the APK, fetched in a desktop browser). The constant below is
   only a desktop-preview fallback — REPLACE the placeholder in
   activation-config.json after the activation server is deployed. */
(function () {
  "use strict";
  var FALLBACK_SERVER_URL = "https://al-asdiqqa-activation.al-asdiqqa.workers.dev";
  var MESSENGER = "https://m.me/61571624134643";
  var GRACE_MS = 7 * 24 * 60 * 60 * 1000; // offline grace: 7 days from last successful validation
  var cfg = window.APP_CONFIG || {};
  var STORE_KEY = "al-asdiqqa-activation-" + cfg.app + "-v1";

  function $(id) { return document.getElementById(id); }
  function setStatus(msg, kind) {
    var el = $("gate-status");
    el.textContent = msg || "";
    el.className = "status" + (kind ? " " + kind : "");
  }
  function loadStored() {
    try { return JSON.parse(localStorage.getItem(STORE_KEY) || "null"); } catch (e) { return null; }
  }
  function saveStored(v) { try { localStorage.setItem(STORE_KEY, JSON.stringify(v)); } catch (e) {} }
  function clearStored() { try { localStorage.removeItem(STORE_KEY); } catch (e) {} }

  async function serverUrl() {
    // In the APK the native bridge returns assets/activation-config.json verbatim.
    try {
      if (window.AlAsdiqqaNative && window.AlAsdiqqaNative.getActivationConfig) {
        var parsed = JSON.parse(window.AlAsdiqqaNative.getActivationConfig());
        if (parsed && parsed.SERVER_URL) return String(parsed.SERVER_URL).replace(/\/+$/, "");
      }
    } catch (e) {}
    try {
      var res = await fetch("activation-config.json", { cache: "no-store" });
      if (res.ok) {
        var j = await res.json();
        if (j && j.SERVER_URL) return String(j.SERVER_URL).replace(/\/+$/, "");
      }
    } catch (e) {}
    return FALLBACK_SERVER_URL;
  }
  function deviceHash() {
    try {
      if (window.AlAsdiqqaNative && window.AlAsdiqqaNative.getDeviceHash) {
        return String(window.AlAsdiqqaNative.getDeviceHash() || "");
      }
    } catch (e) {}
    // Desktop preview only: a stable per-browser hash so the gate can be tested.
    var key = "al-asdiqqa-preview-device";
    var v = null;
    try { v = localStorage.getItem(key); } catch (e) {}
    if (!v) {
      v = "preview-" + Math.random().toString(36).slice(2) + Date.now().toString(36);
      try { localStorage.setItem(key, v); } catch (e) {}
    }
    return v;
  }
  function normalizeCode(code) { return String(code || "").trim().toUpperCase().replace(/\s+/g, ""); }

  /* Owner master key (AA-MASTER-...): verified OFFLINE, same signed-key
     check as the Telegram bot + translator page, so the owner's one key
     opens every app with no server/internet. Pure-JS SHA-256/HMAC because
     crypto.subtle is unavailable in a file:// WebView. Only the obfuscated
     signing secret is embedded (same as translator page) — never the key. */
  var _ENC = [135, 92, 172, 68, 5, 111, 46, 64, 204, 162, 223, 93, 182, 176, 8, 172, 138, 47, 253, 244, 175, 38, 121, 129];
  var _MASK = 57, _ALPHA = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  var _K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  function _sha256(bytes) {
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var len = bytes.length, total = (((len + 9 + 63) >> 6) << 6), msg = new Uint8Array(total);
    msg.set(bytes); msg[len] = 0x80;
    var dv = new DataView(msg.buffer);
    dv.setUint32(total - 4, (len << 3) >>> 0); dv.setUint32(total - 8, Math.floor(len / 0x20000000));
    var w = new Uint32Array(64);
    function rr(x, n) { return (x >>> n) | (x << (32 - n)); }
    for (var off = 0; off < total; off += 64) {
      var i, t;
      for (i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (i = 16; i < 64; i++) {
        var s0 = rr(w[i-15],7) ^ rr(w[i-15],18) ^ (w[i-15] >>> 3);
        var s1 = rr(w[i-2],17) ^ rr(w[i-2],19) ^ (w[i-2] >>> 10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
      }
      var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
      for (t = 0; t < 64; t++) {
        var S1 = rr(e,6) ^ rr(e,11) ^ rr(e,25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + _K[t] + w[t]) >>> 0;
        var S0 = rr(a,2) ^ rr(a,13) ^ rr(a,22);
        var mj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + mj) >>> 0;
        h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
      }
      H = [(H[0]+a)>>>0,(H[1]+b)>>>0,(H[2]+c)>>>0,(H[3]+d)>>>0,(H[4]+e)>>>0,(H[5]+f)>>>0,(H[6]+g)>>>0,(H[7]+h)>>>0];
    }
    var out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (var j = 0; j < 8; j++) odv.setUint32(j * 4, H[j]);
    return out;
  }
  function _hmac(key, data) {
    if (key.length > 64) key = _sha256(key);
    var ipad = new Uint8Array(64), opad = new Uint8Array(64), i;
    for (i = 0; i < 64; i++) { var kb = i < key.length ? key[i] : 0; ipad[i] = kb ^ 0x36; opad[i] = kb ^ 0x5c; }
    var inner = new Uint8Array(64 + data.length); inner.set(ipad); inner.set(data, 64);
    var ih = _sha256(inner);
    var outer = new Uint8Array(64 + ih.length); outer.set(opad); outer.set(ih, 64);
    return _sha256(outer);
  }
  function verifyMasterKey(code) {
    var p = normalizeCode(code).split("-");
    if (p.length !== 4 || p[0] !== "AA" || p[1] !== "MASTER") return false;
    var secret = new Uint8Array(_ENC.map(function (b) { return b ^ _MASK; }));
    var msg = new Uint8Array(("MASTER:" + p[2]).split("").map(function (ch) { return ch.charCodeAt(0); }));
    var sig = _hmac(secret, msg), check = "";
    for (var i = 0; i < 6; i++) check += _ALPHA[sig[i] % _ALPHA.length];
    return check === p[3];
  }

  // POST {code, app, deviceHash} to SERVER_URL + /activate (first time) or /validate.
  // Resolves {ok:true, expiresAt} | {ok:false, error, message} | {network:true}
  async function callServer(code, mode) {
    var base = await serverUrl();
    var url = /\/(activate|validate)$/.test(base) ? base : base + "/" + mode;
    var controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    var timer = controller ? setTimeout(function () { controller.abort(); }, 12000) : null;
    try {
      var res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code, app: cfg.app, deviceHash: deviceHash() }),
        signal: controller ? controller.signal : undefined
      });
      var body = null;
      try { body = await res.json(); } catch (e) {}
      if (body && body.ok === true) return { ok: true, expiresAt: body.expiresAt || null, plan: body.plan || "" };
      if (body && body.ok === false) {
        return { ok: false, error: body.error || "", message: body.message || "কোডটি গ্রহণ করা হয়নি।" };
      }
      // Unexpected response (e.g. placeholder server not deployed yet): treat as unreachable.
      return { network: true };
    } catch (e) {
      return { network: true };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  function enterApp(entry) {
    try { sessionStorage.setItem("al-asdiqqa-apk-entry", entry); } catch (e) {}
    location.replace(cfg.target);
  }
  function expiryPassed(stored) {
    return !!(stored && stored.expiresAt && Date.parse(stored.expiresAt) <= Date.now());
  }
  function withinGrace(stored) {
    return !!(stored && stored.code && !expiryPassed(stored) &&
      Date.now() - (stored.lastValidated || 0) <= GRACE_MS);
  }
  function rejectionMessage(result) {
    var msg = result.message || "কোডটি গ্রহণ করা হয়নি।";
    if ((result.error === "device_limit_exceeded" || /device/i.test(result.error || "")) &&
        msg.indexOf("এই কোড অন্য ফোনে চলছে") < 0) {
      msg = "এই কোড অন্য ফোনে চলছে। " + msg;
    }
    return msg;
  }

  async function activateWithCode(code, mode) {
    if (verifyMasterKey(code)) {
      saveStored({ code: code, master: true, expiresAt: null, lastValidated: Date.now() });
      setStatus("সফল হয়েছে। অ্যাপ খুলছে…", "good");
      enterApp("paid");
      return true;
    }
    setStatus("যাচাই করা হচ্ছে… ইন্টারনেট লাগবে।", "");
    var result = await callServer(code, mode);
    if (result.ok) {
      saveStored({ code: code, expiresAt: result.expiresAt, lastValidated: Date.now() });
      setStatus("সফল হয়েছে। অ্যাপ খুলছে…", "good");
      enterApp("paid");
      return true;
    }
    if (result.network) {
      setStatus("সার্ভারে পৌঁছানো যাচ্ছে না। ইন্টারনেট চালু করে আবার চেষ্টা করুন। প্রথমবার কোড চালু করতে ইন্টারনেট অবশ্যই লাগবে।", "bad");
      return false;
    }
    // Expired / revoked / device-limit / wrong code: lock, and clear stored
    // activation so the offline grace cannot bypass this rejection.
    clearStored();
    setStatus(rejectionMessage(result), "bad");
    return false;
  }

  async function launchCheck() {
    var stored = loadStored();
    if (!stored || !stored.code) {
      setStatus(cfg.freeTrial
        ? "পাঠ ১ সম্পূর্ণ ফ্রি খেলতে পারবেন। বাকি সব খুলতে আপনার কোড দিন।"
        : "অ্যাপটি ব্যবহার করতে আপনার কোড দিন। প্রথমবার কোড চালু করতে ইন্টারনেট লাগবে।", "");
      return;
    }
    var input = $("gate-code");
    if (input && !input.value) input.value = stored.code;
    if (stored.master && verifyMasterKey(stored.code)) { enterApp("paid"); return; }
    setStatus("আপনার কোড যাচাই করা হচ্ছে…", "");
    var result = await callServer(stored.code, "validate");
    if (result.ok) {
      saveStored({ code: stored.code, expiresAt: result.expiresAt, lastValidated: Date.now() });
      enterApp("paid");
      return;
    }
    if (result.network) {
      if (withinGrace(stored)) { enterApp("paid"); return; }
      if (expiryPassed(stored)) {
        setStatus("কোডের মেয়াদ শেষ হয়ে গেছে। নতুন কোড পেতে Messenger-এ যোগাযোগ করুন।", "bad");
      } else {
        setStatus("অনেকদিন ইন্টারনেট ছাড়া চলেছে। নিরাপত্তার জন্য একবার ইন্টারনেট চালু করে অ্যাপটি খুলুন, তাহলেই আবার চলবে।", "bad");
      }
      return;
    }
    clearStored();
    if (input) input.value = stored.code;
    setStatus(rejectionMessage(result), "bad");
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("gate-title").textContent = cfg.titleBn || "";
    $("gate-price").textContent = cfg.priceBn || "";
    var ver = $("gate-version");
    if (ver) ver.textContent = "সংস্করণ: " + (cfg.version || "?") + " — মাস্টার কী ইন্টারনেট ছাড়াই চলবে।";
    var messenger = $("gate-messenger");
    messenger.href = MESSENGER;
    var freeBtn = $("gate-free");
    if (cfg.freeTrial) {
      freeBtn.hidden = false;
      freeBtn.addEventListener("click", function () { enterApp("free"); });
    } else {
      freeBtn.hidden = true;
    }
    $("gate-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var code = normalizeCode($("gate-code").value);
      if (!code) { setStatus("কোডটি লিখুন।", "bad"); return; }
      var btn = $("gate-submit");
      btn.disabled = true;
      activateWithCode(code, "activate").then(function () { btn.disabled = false; });
    });
    launchCheck();
  });
})();
