/* আল আছদিক্বা / Al Asdiqqa / الأصدقاء — Madrasa app on-device backend.
   Intercepts fetch POSTs to ./actions ({action,args}) and implements the
   server actions (server/src/actions.ts) against localStorage, so each
   buyer's madrasa data stays on their own phone. No network is used here. */
(function () {
  "use strict";
  var DB_KEY = "al-asdiqqa-madrasa-db-v1";
  var BN_DIGITS = ["০", "১", "২", "৩", "৪", "৫", "৬", "৭", "৮", "৯"];
  function bnNum(n) { return String(n).replace(/\d/g, function (d) { return BN_DIGITS[Number(d)]; }); }
  function nowMs() { return Date.now(); }

  /* ---------- SHA-256 (crypto.subtle when available, pure-JS fallback) ---------- */
  function sha256Sync(ascii) {
    // Compact standard SHA-256 over the UTF-8 bytes of the input.
    var bytes = unescape(encodeURIComponent(ascii));
    var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var msg = [];
    for (var i = 0; i < bytes.length; i++) msg.push(bytes.charCodeAt(i) & 0xff);
    var bitLen = msg.length * 8;
    msg.push(0x80);
    while (msg.length % 64 !== 56) msg.push(0);
    // 64-bit length (inputs here are short; high word is 0)
    msg.push(0, 0, 0, 0, (bitLen >>> 24) & 0xff, (bitLen >>> 16) & 0xff, (bitLen >>> 8) & 0xff, bitLen & 0xff);
    function rr(x, n) { return (x >>> n) | (x << (32 - n)); }
    var w = new Array(64);
    for (var b = 0; b < msg.length; b += 64) {
      var t;
      for (t = 0; t < 16; t++) w[t] = (msg[b + t * 4] << 24) | (msg[b + t * 4 + 1] << 16) | (msg[b + t * 4 + 2] << 8) | msg[b + t * 4 + 3];
      for (t = 16; t < 64; t++) {
        var s0 = rr(w[t - 15], 7) ^ rr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        var s1 = rr(w[t - 2], 17) ^ rr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }
      var a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (t = 0; t < 64; t++) {
        var S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + K[t] + w[t]) | 0;
        var S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22);
        var maj = (a & bb) ^ (a & c) ^ (bb & c);
        var temp2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + temp1) | 0; d = c; c = bb; bb = a; a = (temp1 + temp2) | 0;
      }
      H = [(H[0] + a) | 0, (H[1] + bb) | 0, (H[2] + c) | 0, (H[3] + d) | 0, (H[4] + e) | 0, (H[5] + f) | 0, (H[6] + g) | 0, (H[7] + h) | 0];
    }
    return H.map(function (x) { return ("00000000" + (x >>> 0).toString(16)).slice(-8); }).join("");
  }
  function randomBytes(n) {
    var b = new Uint8Array(n);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) crypto.getRandomValues(b);
    else for (var i = 0; i < n; i++) b[i] = Math.floor(Math.random() * 256);
    return b;
  }
  function toHex(b) { return Array.prototype.map.call(b, function (x) { return ("0" + x.toString(16)).slice(-2); }).join(""); }
  async function sha256Hex(text) {
    try {
      if (typeof crypto !== "undefined" && crypto.subtle && crypto.subtle.digest) {
        var digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
        return toHex(new Uint8Array(digest));
      }
    } catch (e) { /* fall through */ }
    return sha256Sync(text);
  }
  async function hashSecret(value) {
    var salt = toHex(randomBytes(16));
    return "sha256$" + salt + "$" + (await sha256Hex(salt + ":" + value));
  }
  function timingSafeEqual(a, b) {
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }
  async function verifySecret(stored, value) {
    if (!stored || stored.indexOf("sha256$") !== 0) return !!stored && timingSafeEqual(stored, value);
    var parts = stored.split("$");
    return timingSafeEqual(parts[2] || "", await sha256Hex((parts[1] || "") + ":" + value));
  }
  var RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  function generateRecoveryCode() {
    var chars = [];
    while (chars.length < 16) {
      var bytes = randomBytes(32);
      for (var i = 0; i < bytes.length && chars.length < 16; i++) {
        if (bytes[i] < 248) chars.push(RECOVERY_ALPHABET.charAt(bytes[i] % 31));
      }
    }
    var raw = chars.join("");
    return raw.slice(0, 4) + "-" + raw.slice(4, 8) + "-" + raw.slice(8, 12) + "-" + raw.slice(12, 16);
  }
  function normalizeRecoveryCode(code) { return String(code || "").toUpperCase().replace(/[^A-Z0-9]/g, ""); }

  /* ---------- local DB ---------- */
  var TABLES = ["classes", "students", "teachers", "attendance", "feePayments", "hifzEntries", "exams", "results",
    "notices", "accountEntries", "routineEntries", "teacherAttendance", "salaryPayments", "amalEntries",
    "notifications", "scanEvents", "holidays", "attendancePhotos"];
  function defaultSettings() {
    return { id: 1, madrasaName: "", madrasaCode: "", address: "", phone: "", adminName: "", adminPin: "",
      recoveryCodeHash: "", recoveryAttempts: 0, recoveryLockedUntil: 0, pinAttempts: 0, pinLockedUntil: 0,
      institutionType: "both", madrasaClassesSeeded: 0, schoolClassesSeeded: 0 };
  }
  function freshDb() {
    var db = { settings: defaultSettings(), seq: {} };
    TABLES.forEach(function (t) { db[t] = []; db.seq[t] = 1; });
    return db;
  }
  function loadDb() {
    try {
      var raw = localStorage.getItem(DB_KEY);
      if (!raw) return freshDb();
      var db = JSON.parse(raw);
      if (!db.settings) db.settings = defaultSettings();
      TABLES.forEach(function (t) { if (!Array.isArray(db[t])) db[t] = []; });
      if (!db.seq) db.seq = {};
      TABLES.forEach(function (t) {
        if (!db.seq[t]) db.seq[t] = db[t].reduce(function (m, r) { return Math.max(m, r.id || 0); }, 0) + 1;
      });
      return db;
    } catch (e) { return freshDb(); }
  }
  function saveDb(db) { localStorage.setItem(DB_KEY, JSON.stringify(db)); }
  function insert(db, table, row) {
    row.id = db.seq[table]++;
    if (row.createdAt === undefined) row.createdAt = nowMs();
    db[table].push(row);
    return row;
  }
  function removeWhere(db, table, fn) { db[table] = db[table].filter(function (r) { return !fn(r); }); }

  async function issueRecoveryCode(db) {
    var code = generateRecoveryCode();
    db.settings.recoveryCodeHash = await hashSecret(normalizeRecoveryCode(code));
    db.settings.recoveryAttempts = 0;
    db.settings.recoveryLockedUntil = 0;
    return code;
  }
  async function checkPin(db, pin) {
    var s = db.settings, now = nowMs();
    if (s.pinLockedUntil > now) return { ok: false, lockedMinutes: Math.ceil((s.pinLockedUntil - now) / 60000) };
    if (await verifySecret(s.adminPin, pin)) {
      s.pinAttempts = 0; s.pinLockedUntil = 0;
      if (s.adminPin.indexOf("sha256$") !== 0) s.adminPin = await hashSecret(pin);
      return { ok: true, lockedMinutes: 0 };
    }
    var attempts = s.pinAttempts + 1;
    if (attempts >= 5) { s.pinAttempts = 0; s.pinLockedUntil = now + 5 * 60000; return { ok: false, lockedMinutes: 5 }; }
    s.pinAttempts = attempts;
    return { ok: false, lockedMinutes: 0 };
  }
  function pinError(check) {
    return check.lockedMinutes > 0
      ? "অনেকবার ভুল PIN দেওয়া হয়েছে। নিরাপত্তার জন্য " + bnNum(check.lockedMinutes) + " মিনিট পর আবার চেষ্টা করুন।"
      : "বর্তমান PIN মিলছে না।";
  }
  function notify(db, n) {
    insert(db, "notifications", { audience: n.audience, studentId: n.studentId || 0, teacherId: n.teacherId || 0,
      kind: n.kind, title: n.title, body: n.body || "", date: n.date, isRead: 0 });
  }
  var MADRASA_CLASSES = ["নূরানী", "নাজেরা", "হিফজ", "ইবতেদাইয়্যাহ", "মুতাওয়াসসিতাহ", "সানাবিয়্যাহ", "ফযিলত", "তাকমীল"];
  var SCHOOL_CLASSES = ["১ম শ্রেণি", "২য় শ্রেণি", "৩য় শ্রেণি", "৪র্থ শ্রেণি", "৫ম শ্রেণি", "৬ষ্ঠ শ্রেণি", "৭ম শ্রেণি", "৮ম শ্রেণি", "৯ম শ্রেণি", "১০ম শ্রেণি", "এসএসসি"];
  function ensurePresetClasses(db) {
    var s = db.settings;
    var wantMadrasa = (s.institutionType === "madrasa" || s.institutionType === "both") && !s.madrasaClassesSeeded;
    var wantSchool = (s.institutionType === "school" || s.institutionType === "both") && !s.schoolClassesSeeded;
    if (!wantMadrasa && !wantSchool) return;
    var existing = {};
    db.classes.forEach(function (c) { existing[c.name] = true; });
    if (wantMadrasa) MADRASA_CLASSES.forEach(function (name, i) { if (!existing[name]) insert(db, "classes", { name: name, kind: "madrasa", sortOrder: 10 + i }); });
    if (wantSchool) SCHOOL_CLASSES.forEach(function (name, i) { if (!existing[name]) insert(db, "classes", { name: name, kind: "school", sortOrder: 100 + i }); });
    if (wantMadrasa) s.madrasaClassesSeeded = 1;
    if (wantSchool) s.schoolClassesSeeded = 1;
  }

  /* ---------- shapes / input defaults ---------- */
  function studentShape(r) {
    return { id: r.id, name: r.name, fatherName: r.fatherName || "", motherName: r.motherName || "",
      guardianPhone: r.guardianPhone || "", guardianName: r.guardianName || "", dateOfBirth: r.dateOfBirth || "",
      className: r.className || "", section: r.section || "", roll: r.roll || "", admissionDate: r.admissionDate || "",
      monthlyFee: r.monthlyFee || 0, address: r.address || "", gender: r.gender || "ছেলে", status: r.status || "active" };
  }
  function teacherShape(r) {
    return { id: r.id, name: r.name, phone: r.phone || "", subject: r.subject || "", designation: r.designation || "",
      salary: r.salary || 0, joiningDate: r.joiningDate || "", status: r.status || "active" };
  }
  function str(v, d) { return v === undefined || v === null ? (d || "") : String(v); }
  function num(v, d) { var n = Number(v); return isFinite(n) ? n : (d || 0); }
  function studentInput(a) {
    var name = str(a.name).trim(), className = str(a.className).trim();
    if (!name) throw new Error("শিক্ষার্থীর নাম আবশ্যক");
    if (!className) throw new Error("শ্রেণি আবশ্যক");
    return { name: name, fatherName: str(a.fatherName), motherName: str(a.motherName), guardianPhone: str(a.guardianPhone),
      guardianName: str(a.guardianName), dateOfBirth: str(a.dateOfBirth), className: className, section: str(a.section),
      roll: str(a.roll), admissionDate: str(a.admissionDate), monthlyFee: Math.max(0, num(a.monthlyFee)),
      address: str(a.address), gender: str(a.gender, "ছেলে") || "ছেলে" };
  }
  function teacherInput(a) {
    var name = str(a.name).trim();
    if (!name) throw new Error("শিক্ষকের নাম আবশ্যক");
    return { name: name, phone: str(a.phone), subject: str(a.subject), designation: str(a.designation),
      salary: Math.max(0, num(a.salary)), joiningDate: str(a.joiningDate) };
  }
  function byId(rows) { var m = {}; rows.forEach(function (r) { m[r.id] = r; }); return m; }
  function descId(a, b) { return b.id - a.id; }

  /* ---------- actions ---------- */
  var Actions = {
    getSettings: async function (db) {
      var s = db.settings;
      return { madrasaName: s.madrasaName, madrasaCode: s.madrasaCode, address: s.address, phone: s.phone,
        adminName: s.adminName, institutionType: s.institutionType, pinSet: s.adminPin.length > 0,
        recoverySet: s.recoveryCodeHash.length > 0 };
    },
    updateSettings: async function (db, a) {
      var s = db.settings;
      s.madrasaName = str(a.madrasaName).trim(); s.madrasaCode = str(a.madrasaCode).trim();
      s.address = str(a.address).trim(); s.phone = str(a.phone).trim(); s.adminName = str(a.adminName).trim();
      s.institutionType = ["madrasa", "school", "both"].indexOf(a.institutionType) >= 0 ? a.institutionType : "both";
      ensurePresetClasses(db);
      return { ok: true };
    },
    listClasses: async function (db) {
      ensurePresetClasses(db);
      var s = db.settings;
      var all = db.classes.slice().sort(function (x, y) { return x.sortOrder - y.sortOrder || x.id - y.id; });
      var visible = all.filter(function (c) {
        return c.kind === "custom" ||
          (c.kind === "madrasa" && (s.institutionType === "madrasa" || s.institutionType === "both")) ||
          (c.kind === "school" && (s.institutionType === "school" || s.institutionType === "both"));
      });
      var counts = {};
      db.students.forEach(function (st) { if (st.status === "active") counts[st.className] = (counts[st.className] || 0) + 1; });
      return { institutionType: s.institutionType,
        classes: visible.map(function (c) { return { id: c.id, name: c.name, kind: c.kind, sortOrder: c.sortOrder, studentCount: counts[c.name] || 0 }; }),
        hiddenNames: all.filter(function (c) { return visible.indexOf(c) < 0; }).map(function (c) { return c.name; }) };
    },
    addClass: async function (db, a) {
      ensurePresetClasses(db);
      var name = str(a.name).trim();
      if (!name) throw new Error("শ্রেণির নাম লিখুন");
      if (db.classes.some(function (c) { return c.name === name; })) throw new Error("“" + name + "” শ্রেণি আগেই আছে।");
      var sortOrder = Math.max.apply(null, [999].concat(db.classes.map(function (c) { return c.sortOrder; }))) + 1;
      var row = insert(db, "classes", { name: name, kind: "custom", sortOrder: sortOrder });
      return { ok: true, id: row.id };
    },
    updateClass: async function (db, a) {
      var name = str(a.name).trim();
      if (!name) throw new Error("শ্রেণির নাম লিখুন");
      var target = db.classes.find(function (c) { return c.id === a.id; });
      if (!target) throw new Error("শ্রেণিটি পাওয়া যায়নি।");
      if (db.classes.some(function (c) { return c.id !== a.id && c.name === name; })) throw new Error("“" + name + "” শ্রেণি আগেই আছে।");
      if (target.name !== name) {
        var old = target.name; target.name = name;
        db.students.forEach(function (r) { if (r.className === old) r.className = name; });
        db.exams.forEach(function (r) { if (r.className === old) r.className = name; });
        db.routineEntries.forEach(function (r) { if (r.className === old) r.className = name; });
      }
      return { ok: true };
    },
    deleteClass: async function (db, a) { removeWhere(db, "classes", function (c) { return c.id === a.id; }); return { ok: true }; },
    setPin: async function (db, a) {
      if (!/^\d{4,8}$/.test(str(a.pin))) throw new Error("PIN ৪–৮ সংখ্যার হতে হবে");
      var s = db.settings;
      if (s.adminPin.length > 0 && s.recoveryCodeHash.length > 0) {
        if (!a.currentPin) throw new Error("PIN বদলাতে বর্তমান PIN দিন।");
        var check = await checkPin(db, str(a.currentPin));
        if (!check.ok) throw new Error(pinError(check));
      }
      s.adminPin = await hashSecret(str(a.pin)); s.pinAttempts = 0; s.pinLockedUntil = 0;
      var recoveryCode = await issueRecoveryCode(db);
      return { ok: true, recoveryCode: recoveryCode };
    },
    verifyPin: async function (db, a) {
      if (db.settings.adminPin.length === 0) return { ok: false, pinSet: false, lockedMinutes: 0 };
      var check = await checkPin(db, str(a.pin));
      return { ok: check.ok, pinSet: true, lockedMinutes: check.lockedMinutes };
    },
    resetPinWithRecovery: async function (db, a) {
      if (!/^\d{4,8}$/.test(str(a.newPin))) throw new Error("PIN ৪–৮ সংখ্যার হতে হবে");
      var s = db.settings;
      if (s.recoveryCodeHash.length === 0) throw new Error("রিকভারি কোড এখনো সেট করা নেই। প্রথমে মালিকের একবারের সেটআপ সম্পন্ন করুন।");
      var now = nowMs();
      if (s.recoveryLockedUntil > now) throw new Error("অনেকবার ভুল কোড দেওয়া হয়েছে। নিরাপত্তার জন্য " + bnNum(Math.ceil((s.recoveryLockedUntil - now) / 60000)) + " মিনিট পর আবার চেষ্টা করুন।");
      var codeOk = await verifySecret(s.recoveryCodeHash, normalizeRecoveryCode(a.recoveryCode));
      if (!codeOk) {
        var attempts = s.recoveryAttempts + 1;
        if (attempts >= 5) {
          s.recoveryAttempts = 0; s.recoveryLockedUntil = now + 15 * 60000;
          throw new Error("ভুল রিকভারি কোড। নিরাপত্তার জন্য ১৫ মিনিটের জন্য PIN রিসেট বন্ধ রাখা হয়েছে।");
        }
        s.recoveryAttempts = attempts;
        throw new Error("ভুল রিকভারি কোড। আর " + bnNum(5 - attempts) + " বার চেষ্টা করা যাবে।");
      }
      s.adminPin = await hashSecret(str(a.newPin)); s.pinAttempts = 0; s.pinLockedUntil = 0;
      var recoveryCode = await issueRecoveryCode(db);
      return { ok: true, recoveryCode: recoveryCode };
    },
    regenerateRecoveryCode: async function (db, a) {
      if (db.settings.adminPin.length === 0) throw new Error("আগে এডমিন PIN সেট করুন।");
      var check = await checkPin(db, str(a.currentPin));
      if (!check.ok) throw new Error(pinError(check));
      var recoveryCode = await issueRecoveryCode(db);
      return { ok: true, recoveryCode: recoveryCode };
    },
    getDashboard: async function (db, a) {
      var today = str(a.today), month = str(a.month);
      var active = db.students.filter(function (s) { return s.status === "active"; });
      var att = db.attendance.filter(function (r) { return r.date === today; });
      var payments = db.feePayments.filter(function (r) { return r.month === month; });
      var monthAccounts = db.accountEntries.filter(function (r) { return r.date.indexOf(month) === 0; });
      var tAtt = db.teacherAttendance.filter(function (r) { return r.date === today; });
      var salaries = db.salaryPayments.filter(function (r) { return r.month === month; });
      var holidayRows = db.holidays.filter(function (r) { return r.date === today; });
      var monthExpected = active.reduce(function (sum, s) { return sum + s.monthlyFee; }, 0);
      var monthCollected = payments.reduce(function (sum, p) { return sum + p.amount; }, 0);
      var salaryPaid = salaries.reduce(function (sum, x) { return sum + x.amount; }, 0);
      return {
        totalStudents: db.students.length, activeStudents: active.length,
        totalTeachers: db.teachers.filter(function (t) { return t.status === "active"; }).length,
        presentToday: att.filter(function (x) { return x.status === "present"; }).length,
        absentToday: att.filter(function (x) { return x.status === "absent"; }).length,
        lateToday: att.filter(function (x) { return x.status === "late"; }).length,
        markedToday: att.length, monthExpected: monthExpected, monthCollected: monthCollected,
        monthDue: Math.max(0, monthExpected - monthCollected),
        incomeMonth: monthAccounts.filter(function (x) { return x.type === "income"; }).reduce(function (s, x) { return s + x.amount; }, 0),
        expenseMonth: monthAccounts.filter(function (x) { return x.type === "expense"; }).reduce(function (s, x) { return s + x.amount; }, 0),
        teacherPresentToday: tAtt.filter(function (x) { return x.status !== "absent"; }).length,
        teacherMarkedToday: tAtt.length, salaryPaidMonth: salaryPaid,
        salaryDueMonth: Math.max(0, db.teachers.filter(function (t) { return t.status === "active"; }).reduce(function (sum, t) { return sum + t.salary; }, 0) - salaryPaid),
        unreadNotifications: db.notifications.filter(function (n) { return n.isRead === 0; }).length,
        holidayToday: holidayRows.length > 0, holidayTitle: holidayRows.length ? holidayRows[0].title : ""
      };
    },
    listStudents: async function (db) {
      var rows = db.students.slice().sort(function (x, y) {
        return String(x.className).localeCompare(String(y.className)) || String(x.roll).localeCompare(String(y.roll)) || String(x.name).localeCompare(String(y.name));
      });
      return { students: rows.map(studentShape) };
    },
    addStudent: async function (db, a) {
      var input = studentInput(a); input.status = "active";
      return { id: insert(db, "students", input).id };
    },
    updateStudent: async function (db, a) {
      var row = db.students.find(function (r) { return r.id === a.id; });
      if (row) { Object.assign(row, studentInput(a)); row.status = a.status === "inactive" ? "inactive" : "active"; }
      return { ok: true };
    },
    deleteStudent: async function (db, a) {
      ["attendance", "feePayments", "hifzEntries", "results", "amalEntries", "notifications"].forEach(function (t) {
        removeWhere(db, t, function (r) { return r.studentId === a.id; });
      });
      removeWhere(db, "attendancePhotos", function (r) { return r.personType === "student" && r.personId === a.id; });
      removeWhere(db, "students", function (r) { return r.id === a.id; });
      return { ok: true };
    },
    listTeachers: async function (db) {
      return { teachers: db.teachers.slice().sort(function (x, y) { return String(x.name).localeCompare(String(y.name)); }).map(teacherShape) };
    },
    addTeacher: async function (db, a) {
      var input = teacherInput(a); input.status = "active";
      return { id: insert(db, "teachers", input).id };
    },
    updateTeacher: async function (db, a) {
      var row = db.teachers.find(function (r) { return r.id === a.id; });
      if (row) { Object.assign(row, teacherInput(a)); row.status = a.status === "inactive" ? "inactive" : "active"; }
      return { ok: true };
    },
    deleteTeacher: async function (db, a) {
      removeWhere(db, "teacherAttendance", function (r) { return r.teacherId === a.id; });
      removeWhere(db, "salaryPayments", function (r) { return r.teacherId === a.id; });
      removeWhere(db, "notifications", function (r) { return r.teacherId === a.id; });
      removeWhere(db, "attendancePhotos", function (r) { return r.personType === "teacher" && r.personId === a.id; });
      removeWhere(db, "scanEvents", function (r) { return r.personType === "teacher" && r.teacherId === a.id; });
      removeWhere(db, "teachers", function (r) { return r.id === a.id; });
      return { ok: true };
    },
    getAttendance: async function (db, a) {
      return { records: db.attendance.filter(function (r) { return r.date === a.date; })
        .map(function (r) { return { studentId: r.studentId, status: r.status }; }) };
    },
    saveAttendance: async function (db, a) {
      var records = Array.isArray(a.records) ? a.records : [];
      records.forEach(function (rec) {
        var existing = db.attendance.find(function (r) { return r.studentId === rec.studentId && r.date === a.date; });
        if (existing) existing.status = rec.status;
        else insert(db, "attendance", { studentId: rec.studentId, date: a.date, status: rec.status });
      });
      var students = byId(db.students);
      records.forEach(function (rec) {
        removeWhere(db, "notifications", function (n) { return n.studentId === rec.studentId && n.kind === "attendance" && n.date === a.date; });
        if (rec.status !== "present") {
          removeWhere(db, "notifications", function (n) { return n.studentId === rec.studentId && n.kind === "scan-attendance" && n.date === a.date; });
          var st = students[rec.studentId];
          notify(db, { audience: "guardian", studentId: rec.studentId, kind: "attendance", date: a.date,
            title: (rec.status === "absent" ? "অনুপস্থিত: " : "দেরিতে উপস্থিত: ") + (st ? st.name : ""),
            body: a.date + " তারিখে " + (st ? st.name : "শিক্ষার্থী") + " " + (rec.status === "absent" ? "মাদ্রাসায় অনুপস্থিত" : "দেরিতে উপস্থিত হয়েছে") + "।" });
        }
      });
      return { ok: true };
    },
    listPayments: async function (db, a) {
      var students = byId(db.students);
      return { payments: db.feePayments.filter(function (r) { return r.month === a.month; }).sort(descId)
        .map(function (r) { return { id: r.id, studentId: r.studentId,
          studentName: students[r.studentId] ? students[r.studentId].name : "(মুছে ফেলা হয়েছে)",
          className: students[r.studentId] ? students[r.studentId].className : "",
          month: r.month, amount: r.amount, date: r.date, method: r.method, note: r.note }; }) };
    },
    addPayment: async function (db, a) {
      if (!(num(a.amount) > 0)) throw new Error("টাকার পরিমাণ দিতে হবে");
      var row = insert(db, "feePayments", { studentId: a.studentId, month: str(a.month), amount: num(a.amount),
        date: str(a.date), method: str(a.method, "নগদ") || "নগদ", note: str(a.note) });
      var st = db.students.find(function (r) { return r.id === a.studentId; });
      notify(db, { audience: "guardian", studentId: a.studentId, kind: "fee", date: str(a.date),
        title: "বেতন জমা হয়েছে: " + (st ? st.name : ""),
        body: a.month + " মাসের বেতন বাবদ " + a.amount + " টাকা জমা হয়েছে। রশিদ নং " + row.id + "।" });
      return { id: row.id };
    },
    deletePayment: async function (db, a) { removeWhere(db, "feePayments", function (r) { return r.id === a.id; }); return { ok: true }; }
  };

  Object.assign(Actions, {
    listHifz: async function (db, a) {
      var students = byId(db.students);
      var rows = db.hifzEntries.filter(function (r) { return !a.studentId || r.studentId === a.studentId; })
        .sort(descId).slice(0, a.limit || 100);
      return { entries: rows.map(function (r) { return { id: r.id, studentId: r.studentId,
        studentName: students[r.studentId] ? students[r.studentId].name : "(মুছে ফেলা হয়েছে)",
        className: students[r.studentId] ? students[r.studentId].className : "", date: r.date, sabak: r.sabak,
        sabki: r.sabki, saatSabak: r.saatSabak, amokhta: r.amokhta, manzil: r.manzil, rating: r.rating, note: r.note }; }) };
    },
    addHifz: async function (db, a) {
      var row = insert(db, "hifzEntries", { studentId: a.studentId, date: str(a.date), sabak: str(a.sabak),
        sabki: str(a.sabki), saatSabak: str(a.saatSabak), amokhta: str(a.amokhta), manzil: str(a.manzil),
        rating: str(a.rating, "ভালো") || "ভালো", note: str(a.note) });
      var st = db.students.find(function (r) { return r.id === a.studentId; });
      notify(db, { audience: "guardian", studentId: a.studentId, kind: "hifz", date: str(a.date),
        title: "সবক রিপোর্ট: " + (st ? st.name : ""),
        body: [a.sabak && "সবক: " + a.sabak, a.saatSabak && "সাত সবক: " + a.saatSabak,
          a.amokhta && "আমোখতা: " + a.amokhta, "মূল্যায়ন: " + row.rating].filter(Boolean).join(" • ") });
      return { id: row.id };
    },
    deleteHifz: async function (db, a) { removeWhere(db, "hifzEntries", function (r) { return r.id === a.id; }); return { ok: true }; },
    listExams: async function (db) {
      return { exams: db.exams.slice().sort(descId).map(function (r) {
        return { id: r.id, name: r.name, className: r.className, date: r.date }; }) };
    },
    addExam: async function (db, a) {
      var name = str(a.name).trim();
      if (!name) throw new Error("পরীক্ষার নাম আবশ্যক");
      return { id: insert(db, "exams", { name: name, className: str(a.className), date: str(a.date) }).id };
    },
    deleteExam: async function (db, a) {
      removeWhere(db, "results", function (r) { return r.examId === a.id; });
      removeWhere(db, "exams", function (r) { return r.id === a.id; });
      return { ok: true };
    },
    listResults: async function (db, a) {
      return { results: db.results.filter(function (r) { return r.examId === a.examId; }).map(function (r) {
        return { id: r.id, studentId: r.studentId, subject: r.subject, marks: r.marks, totalMarks: r.totalMarks }; }) };
    },
    saveResult: async function (db, a) {
      var subject = str(a.subject).trim();
      var existing = db.results.find(function (r) { return r.examId === a.examId && r.studentId === a.studentId && r.subject === subject; });
      if (existing) { existing.marks = num(a.marks); existing.totalMarks = num(a.totalMarks, 100) || 100; }
      else insert(db, "results", { examId: a.examId, studentId: a.studentId, subject: subject,
        marks: num(a.marks), totalMarks: num(a.totalMarks, 100) || 100 });
      return { ok: true };
    },
    listNotices: async function (db) {
      return { notices: db.notices.slice().sort(descId).map(function (r) {
        return { id: r.id, title: r.title, body: r.body, date: r.date, audience: r.audience }; }) };
    },
    addNotice: async function (db, a) {
      var title = str(a.title).trim();
      if (!title) throw new Error("শিরোনাম আবশ্যক");
      var row = insert(db, "notices", { title: title, body: str(a.body), date: str(a.date),
        audience: str(a.audience, "সবাই") || "সবাই" });
      var aud = a.audience === "শিক্ষক" ? "teacher" : (a.audience === "অভিভাবক" || a.audience === "শিক্ষার্থী") ? "guardian" : "all";
      notify(db, { audience: aud, kind: "notice", date: str(a.date), title: title, body: str(a.body) });
      return { id: row.id };
    },
    deleteNotice: async function (db, a) { removeWhere(db, "notices", function (r) { return r.id === a.id; }); return { ok: true }; },
    listAccounts: async function (db, a) {
      var rows = db.accountEntries.slice().sort(function (x, y) { return String(y.date).localeCompare(String(x.date)) || y.id - x.id; });
      var monthRows = rows.filter(function (r) { return r.date.indexOf(str(a.month)) === 0; });
      var fundIncome = rows.filter(function (r) { return r.type === "income"; }).reduce(function (s, r) { return s + r.amount; }, 0);
      var fundExpense = rows.filter(function (r) { return r.type === "expense"; }).reduce(function (s, r) { return s + r.amount; }, 0);
      return { entries: monthRows.map(function (r) { return { id: r.id, date: r.date, type: r.type,
          category: r.category, amount: r.amount, note: r.note }; }),
        totalIncome: monthRows.filter(function (r) { return r.type === "income"; }).reduce(function (s, r) { return s + r.amount; }, 0),
        totalExpense: monthRows.filter(function (r) { return r.type === "expense"; }).reduce(function (s, r) { return s + r.amount; }, 0),
        fundIncome: fundIncome, fundExpense: fundExpense, fundBalance: fundIncome - fundExpense };
    },
    addAccountEntry: async function (db, a) {
      if (!(num(a.amount) > 0)) throw new Error("টাকার পরিমাণ দিতে হবে");
      return { id: insert(db, "accountEntries", { date: str(a.date), type: a.type === "expense" ? "expense" : "income",
        category: str(a.category), amount: num(a.amount), note: str(a.note) }).id };
    },
    deleteAccountEntry: async function (db, a) { removeWhere(db, "accountEntries", function (r) { return r.id === a.id; }); return { ok: true }; },
    listRoutine: async function (db) {
      return { entries: db.routineEntries.slice().sort(function (x, y) {
          return String(x.className).localeCompare(String(y.className)) || String(x.day).localeCompare(String(y.day)); })
        .map(function (r) { return { id: r.id, className: r.className, day: r.day, period: r.period,
          time: r.time, subject: r.subject, teacherName: r.teacherName }; }) };
    },
    addRoutineEntry: async function (db, a) {
      var className = str(a.className).trim();
      if (!className) throw new Error("শ্রেণি আবশ্যক");
      return { id: insert(db, "routineEntries", { className: className, day: str(a.day), period: str(a.period),
        time: str(a.time), subject: str(a.subject), teacherName: str(a.teacherName) }).id };
    },
    deleteRoutineEntry: async function (db, a) { removeWhere(db, "routineEntries", function (r) { return r.id === a.id; }); return { ok: true }; },
    getTeacherAttendance: async function (db, a) {
      var rows = db.teacherAttendance.filter(function (r) { return r.date === a.date; });
      var scans = db.scanEvents.filter(function (r) { return r.date === a.date && r.personType === "teacher"; })
        .sort(function (x, y) { return x.id - y.id; });
      var firstScan = {};
      scans.forEach(function (sc) { if (!firstScan[sc.teacherId]) firstScan[sc.teacherId] = sc; });
      var photoBy = {};
      db.attendancePhotos.filter(function (r) { return r.date === a.date && r.personType === "teacher"; })
        .forEach(function (p) { photoBy[p.personId] = p; });
      var records = rows.map(function (r) {
        var photo = photoBy[r.teacherId], sc = firstScan[r.teacherId];
        return { teacherId: r.teacherId, status: r.status, scanTimeLabel: sc ? sc.timeLabel : "",
          scanMethod: sc ? sc.method : "", photoUrl: photo ? photo.dataUrl : "", photoTakenAt: photo ? photo.takenAt : "" };
      });
      Object.keys(firstScan).forEach(function (tid) {
        var teacherId = Number(tid);
        if (!records.some(function (r) { return r.teacherId === teacherId; })) {
          var photo = photoBy[teacherId], sc = firstScan[tid];
          records.push({ teacherId: teacherId, status: "present", scanTimeLabel: sc.timeLabel, scanMethod: sc.method,
            photoUrl: photo ? photo.dataUrl : "", photoTakenAt: photo ? photo.takenAt : "" });
        }
      });
      return { records: records };
    },
    saveTeacherAttendance: async function (db, a) {
      (Array.isArray(a.records) ? a.records : []).forEach(function (rec) {
        var existing = db.teacherAttendance.find(function (r) { return r.teacherId === rec.teacherId && r.date === a.date; });
        if (existing) existing.status = rec.status;
        else insert(db, "teacherAttendance", { teacherId: rec.teacherId, date: a.date, status: rec.status });
      });
      return { ok: true };
    },
    listSalaryPayments: async function (db, a) {
      var teachers = byId(db.teachers);
      return { payments: db.salaryPayments.filter(function (r) { return r.month === a.month; }).sort(descId)
        .map(function (r) { return { id: r.id, teacherId: r.teacherId,
          teacherName: teachers[r.teacherId] ? teachers[r.teacherId].name : "(মুছে ফেলা হয়েছে)",
          designation: teachers[r.teacherId] ? teachers[r.teacherId].designation : "",
          month: r.month, amount: r.amount, date: r.date, method: r.method, note: r.note }; }) };
    },
    addSalaryPayment: async function (db, a) {
      if (!(num(a.amount) > 0)) throw new Error("টাকার পরিমাণ দিতে হবে");
      var row = insert(db, "salaryPayments", { teacherId: a.teacherId, month: str(a.month), amount: num(a.amount),
        date: str(a.date), method: str(a.method, "নগদ") || "নগদ", note: str(a.note) });
      var t = db.teachers.find(function (r) { return r.id === a.teacherId; });
      notify(db, { audience: "teacher", teacherId: a.teacherId, kind: "salary", date: str(a.date),
        title: "বেতন পরিশোধ: " + (t ? t.name : ""),
        body: a.month + " মাসের বেতন বাবদ " + a.amount + " টাকা পরিশোধ করা হয়েছে। টোকেন নং " + row.id + "।" });
      return { id: row.id };
    },
    deleteSalaryPayment: async function (db, a) { removeWhere(db, "salaryPayments", function (r) { return r.id === a.id; }); return { ok: true }; },
    listAmal: async function (db, a) {
      var students = byId(db.students);
      var rows = db.amalEntries.filter(function (r) { return !a.studentId || r.studentId === a.studentId; })
        .sort(descId).slice(0, a.limit || 100);
      return { entries: rows.map(function (r) { return { id: r.id, studentId: r.studentId,
        studentName: students[r.studentId] ? students[r.studentId].name : "(মুছে ফেলা হয়েছে)",
        className: students[r.studentId] ? students[r.studentId].className : "", date: r.date, namaz: r.namaz,
        tilawat: r.tilawat, zikr: r.zikr, dua: r.dua, akhlaq: r.akhlaq, note: r.note }; }) };
    },
    addAmal: async function (db, a) {
      var row = insert(db, "amalEntries", { studentId: a.studentId, date: str(a.date), namaz: str(a.namaz),
        tilawat: str(a.tilawat), zikr: a.zikr ? 1 : 0, dua: a.dua ? 1 : 0,
        akhlaq: str(a.akhlaq, "ভালো") || "ভালো", note: str(a.note) });
      var st = db.students.find(function (r) { return r.id === a.studentId; });
      notify(db, { audience: "guardian", studentId: a.studentId, kind: "amal", date: str(a.date),
        title: "আমল রিপোর্ট: " + (st ? st.name : ""),
        body: [a.namaz && "নামাজ: " + a.namaz, a.tilawat && "তিলাওয়াত: " + a.tilawat, "আখলাক: " + row.akhlaq].filter(Boolean).join(" • ") });
      return { id: row.id };
    },
    deleteAmal: async function (db, a) { removeWhere(db, "amalEntries", function (r) { return r.id === a.id; }); return { ok: true }; },
    listNotifications: async function (db, a) {
      var rows = db.notifications.slice().sort(descId).slice(0, 500);
      var filtered = (a.audience ? rows.filter(function (r) { return r.audience === a.audience || r.audience === "all"; }) : rows)
        .slice(0, a.limit || 200);
      return { notifications: filtered.map(function (r) { return { id: r.id, audience: r.audience, studentId: r.studentId,
          teacherId: r.teacherId, kind: r.kind, title: r.title, body: r.body, date: r.date, isRead: r.isRead }; }),
        unread: rows.filter(function (r) { return r.isRead === 0; }).length };
    },
    addNotification: async function (db, a) {
      var title = str(a.title).trim();
      if (!title) throw new Error("শিরোনাম আবশ্যক");
      return { id: insert(db, "notifications", { audience: ["all", "guardian", "teacher"].indexOf(a.audience) >= 0 ? a.audience : "all",
        studentId: 0, teacherId: 0, kind: "manual", title: title, body: str(a.body), date: str(a.date), isRead: 0 }).id };
    },
    markNotificationRead: async function (db, a) {
      var row = db.notifications.find(function (r) { return r.id === a.id; });
      if (row) row.isRead = 1;
      return { ok: true };
    },
    markAllNotificationsRead: async function (db) {
      db.notifications.forEach(function (r) { r.isRead = 1; });
      return { ok: true };
    },
    deleteNotification: async function (db, a) { removeWhere(db, "notifications", function (r) { return r.id === a.id; }); return { ok: true }; },
    getAttendanceMonth: async function (db, a) {
      return { records: db.attendance.filter(function (r) { return r.date.indexOf(str(a.month)) === 0; })
        .map(function (r) { return { studentId: r.studentId, date: r.date, status: r.status }; }) };
    },
    guardianProfile: async function (db, a) {
      var empty = { student: null, photos: [], attendance: [], hifz: [], amal: [], payments: [], notices: [], notifications: [] };
      var st = db.students.find(function (r) { return r.id === a.studentId; });
      var guardianDigits = st ? String(st.guardianPhone || "").replace(/\D/g, "") : "";
      if (!st || !guardianDigits || str(a.phone).replace(/\D/g, "") !== guardianDigits) return empty;
      var byDateDesc = function (x, y) { return String(y.date).localeCompare(String(x.date)); };
      return {
        student: studentShape(st),
        photos: db.attendancePhotos.filter(function (r) { return r.personType === "student" && r.personId === a.studentId; })
          .sort(byDateDesc).slice(0, 30).map(function (r) { return { id: r.id, date: r.date, takenAt: r.takenAt, url: r.dataUrl }; }),
        attendance: db.attendance.filter(function (r) { return r.studentId === a.studentId; }).sort(byDateDesc).slice(0, 60)
          .map(function (r) { return { date: r.date, status: r.status }; }),
        hifz: db.hifzEntries.filter(function (r) { return r.studentId === a.studentId; }).sort(descId).slice(0, 30)
          .map(function (r) { return { date: r.date, sabak: r.sabak, saatSabak: r.saatSabak, amokhta: r.amokhta, manzil: r.manzil, rating: r.rating }; }),
        amal: db.amalEntries.filter(function (r) { return r.studentId === a.studentId; }).sort(descId).slice(0, 30)
          .map(function (r) { return { date: r.date, namaz: r.namaz, tilawat: r.tilawat, zikr: r.zikr, dua: r.dua, akhlaq: r.akhlaq }; }),
        payments: db.feePayments.filter(function (r) { return r.studentId === a.studentId; }).sort(descId).slice(0, 24)
          .map(function (r) { return { id: r.id, month: r.month, amount: r.amount, date: r.date }; }),
        notices: db.notices.slice().sort(descId).slice(0, 20).map(function (r) {
          return { id: r.id, title: r.title, body: r.body, date: r.date, audience: r.audience }; }),
        notifications: db.notifications.slice().sort(descId).slice(0, 200)
          .filter(function (n) { return n.studentId === a.studentId || n.audience === "all" || (n.audience === "guardian" && n.studentId === 0); })
          .slice(0, 30).map(function (n) { return { id: n.id, title: n.title, body: n.body, date: n.date, kind: n.kind }; })
      };
    },
    teacherProfile: async function (db, a) {
      var empty = { teacher: null, photos: [], salaries: [], attendance: [], routine: [], notices: [], notifications: [] };
      var t = db.teachers.find(function (r) { return r.id === a.teacherId; });
      var teacherDigits = t ? String(t.phone || "").replace(/\D/g, "") : "";
      if (!t || !teacherDigits || str(a.phone).replace(/\D/g, "") !== teacherDigits) return empty;
      var byDateDesc = function (x, y) { return String(y.date).localeCompare(String(x.date)); };
      return {
        teacher: teacherShape(t),
        photos: db.attendancePhotos.filter(function (r) { return r.personType === "teacher" && r.personId === a.teacherId; })
          .sort(byDateDesc).slice(0, 30).map(function (r) { return { id: r.id, date: r.date, takenAt: r.takenAt, url: r.dataUrl }; }),
        salaries: db.salaryPayments.filter(function (r) { return r.teacherId === a.teacherId; }).sort(descId).slice(0, 24)
          .map(function (r) { return { id: r.id, month: r.month, amount: r.amount, date: r.date, method: r.method }; }),
        attendance: db.teacherAttendance.filter(function (r) { return r.teacherId === a.teacherId; }).sort(byDateDesc).slice(0, 60)
          .map(function (r) { return { date: r.date, status: r.status }; }),
        routine: db.routineEntries.filter(function (r) { return t.name && r.teacherName === t.name; })
          .map(function (r) { return { id: r.id, className: r.className, day: r.day, period: r.period, time: r.time, subject: r.subject }; }),
        notices: db.notices.slice().sort(descId).slice(0, 20)
          .filter(function (r) { return r.audience === "শিক্ষক" || r.audience === "সবাই"; })
          .map(function (r) { return { id: r.id, title: r.title, body: r.body, date: r.date, audience: r.audience }; }),
        notifications: db.notifications.slice().sort(descId).slice(0, 200)
          .filter(function (n) { return n.teacherId === a.teacherId || n.audience === "all" || (n.audience === "teacher" && n.teacherId === 0); })
          .slice(0, 30).map(function (n) { return { id: n.id, title: n.title, body: n.body, date: n.date, kind: n.kind }; })
      };
    },
    guardianLookup: async function (db, a) {
      var digits = str(a.phone).replace(/\D/g, "");
      return { students: db.students.filter(function (s) {
          return String(s.guardianPhone || "").replace(/\D/g, "") === digits && digits.length >= 6; })
        .map(function (s) { return { id: s.id, name: s.name, className: s.className, guardianPhone: s.guardianPhone }; }) };
    },
    teacherLookup: async function (db, a) {
      var digits = str(a.phone).replace(/\D/g, "");
      return { teachers: db.teachers.filter(function (t) {
          return String(t.phone || "").replace(/\D/g, "") === digits && digits.length >= 6; })
        .map(function (t) { return { id: t.id, name: t.name, designation: t.designation }; }) };
    },
    uploadAttendancePhoto: async function (db, a) {
      if (["image/jpeg", "image/png", "image/webp"].indexOf(a.mimeType || "image/jpeg") < 0) throw new Error("শুধু ছবি দেওয়া যাবে।");
      var isTeacher = a.personType === "teacher";
      var student = isTeacher ? undefined : db.students.find(function (r) { return r.id === a.personId; });
      var teacher = isTeacher ? db.teachers.find(function (r) { return r.id === a.personId; }) : undefined;
      var person = isTeacher ? teacher : student;
      if (!person) throw new Error(isTeacher ? "এই উস্তাদকে পাওয়া যায়নি।" : "এই শিক্ষার্থীকে পাওয়া যায়নি।");
      if (person.status !== "active") throw new Error(person.name + " এখন তালিকায় নেই।");
      var mime = a.mimeType || "image/jpeg";
      var dataUrl = "data:" + mime + ";base64," + str(a.dataBase64);
      var existing = db.attendancePhotos.find(function (r) {
        return r.personType === a.personType && r.personId === a.personId && r.date === a.date; });
      var hadPhoto = !!existing, id;
      if (existing) { existing.dataUrl = dataUrl; existing.takenAt = str(a.takenAt); id = existing.id; }
      else id = insert(db, "attendancePhotos", { personType: a.personType, personId: a.personId, date: str(a.date),
        takenAt: str(a.takenAt), blobKey: "local/" + a.personType + "-" + a.personId + "-" + a.date, dataUrl: dataUrl }).id;
      var alreadyPresent = false, presentToday = 0, totalCount = 0;
      if (isTeacher && teacher) {
        var attT = db.teacherAttendance.find(function (r) { return r.teacherId === teacher.id && r.date === a.date; });
        alreadyPresent = !!attT && attT.status === "present";
        if (attT) attT.status = "present";
        else insert(db, "teacherAttendance", { teacherId: teacher.id, date: a.date, status: "present" });
        if (!hadPhoto) insert(db, "scanEvents", { personType: "teacher", studentId: 0, teacherId: teacher.id,
          date: a.date, timeLabel: str(a.timeLabel), method: "photo" });
        var priorT = db.notifications.some(function (n) {
          return n.teacherId === teacher.id && n.kind === "teacher-scan-attendance" && n.date === a.date; });
        if (!priorT) notify(db, { audience: "teacher", teacherId: teacher.id, kind: "teacher-scan-attendance", date: a.date,
          title: "✅ উপস্থিত: " + teacher.name,
          body: a.date + " তারিখে" + (a.timeLabel ? " " + a.timeLabel : "") + " " + teacher.name +
            (teacher.designation ? " (" + teacher.designation + ")" : "") +
            " মাদ্রাসায় উপস্থিত হয়েছেন। চেহারার ছবি তুলে হাজিরা নেওয়া হয়েছে, ছবিসহ প্রমাণ সংরক্ষিত আছে।" });
        totalCount = db.teachers.filter(function (t) { return t.status === "active"; }).length;
        presentToday = db.teacherAttendance.filter(function (r) {
          return r.date === a.date && (r.status === "present" || r.status === "late"); }).length;
      } else if (student) {
        var attS = db.attendance.find(function (r) { return r.studentId === student.id && r.date === a.date; });
        alreadyPresent = !!attS && attS.status === "present";
        if (attS) attS.status = "present";
        else insert(db, "attendance", { studentId: student.id, date: a.date, status: "present" });
        if (!hadPhoto) insert(db, "scanEvents", { personType: "student", studentId: student.id, teacherId: 0,
          date: a.date, timeLabel: str(a.timeLabel), method: "photo" });
        var priorS = db.notifications.some(function (n) {
          return n.studentId === student.id && n.kind === "scan-attendance" && n.date === a.date; });
        removeWhere(db, "notifications", function (n) {
          return n.studentId === student.id && n.kind === "attendance" && n.date === a.date; });
        if (!priorS) notify(db, { audience: "guardian", studentId: student.id, kind: "scan-attendance", date: a.date,
          title: "✅ উপস্থিত: " + student.name,
          body: a.date + " তারিখে" + (a.timeLabel ? " " + a.timeLabel : "") + " " + student.name + " (" + student.className +
            (student.roll ? ", রোল " + (bnNum(Number(student.roll)) || student.roll) : "") +
            ") মাদ্রাসায় উপস্থিত হয়েছে। চেহারার ছবি তুলে হাজিরা নেওয়া হয়েছে।" });
        totalCount = db.students.filter(function (x) { return x.status === "active"; }).length;
        presentToday = db.attendance.filter(function (r) {
          return r.date === a.date && (r.status === "present" || r.status === "late"); }).length;
      }
      return { id: id, url: dataUrl, alreadyPresent: alreadyPresent, personType: a.personType, personId: a.personId,
        personName: person.name, className: student ? student.className : "", roll: student ? student.roll : "",
        designation: teacher ? teacher.designation : "", subject: teacher ? teacher.subject : "",
        presentToday: presentToday, totalCount: totalCount };
    },
    listAttendancePhotos: async function (db, a) {
      var students = byId(db.students), teachers = byId(db.teachers);
      return { photos: db.attendancePhotos.filter(function (r) { return r.date === a.date; }).sort(descId)
        .map(function (r) { return { id: r.id, personType: r.personType, personId: r.personId,
          personName: r.personType === "student" ? (students[r.personId] ? students[r.personId].name : "")
            : (teachers[r.personId] ? teachers[r.personId].name : ""),
          date: r.date, takenAt: r.takenAt, url: r.dataUrl }; }) };
    },
    deleteAttendancePhoto: async function (db, a) {
      removeWhere(db, "attendancePhotos", function (r) { return r.id === a.id; });
      return { ok: true };
    },
    scanAttendance: async function (db, a) {
      var code = str(a.code).trim();
      var stuMatch = code.match(/STU[-:_]?(\d+)/i);
      var digitGroups = code.match(/\d+/g) || [];
      var studentId = Number(stuMatch ? stuMatch[1] : digitGroups[digitGroups.length - 1] || "");
      if (!studentId) throw new Error("কোডটি বোঝা যায়নি — আইডি কার্ডের QR স্ক্যান করুন বা শিক্ষার্থীর কোড নম্বর লিখুন।");
      var student = db.students.find(function (r) { return r.id === studentId; });
      if (!student) throw new Error("এই কোডের কোনো শিক্ষার্থী পাওয়া যায়নি।");
      if (student.status !== "active") throw new Error(student.name + " এখন ভর্তি তালিকায় নেই (বিদায়ী)।");
      var existing = db.attendance.find(function (r) { return r.studentId === studentId && r.date === a.date; });
      var alreadyPresent = !!existing && existing.status === "present";
      if (existing) existing.status = "present";
      else insert(db, "attendance", { studentId: studentId, date: a.date, status: "present" });
      insert(db, "scanEvents", { personType: "student", studentId: studentId, teacherId: 0, date: a.date,
        timeLabel: str(a.timeLabel), method: a.method || "qr" });
      var prior = db.notifications.some(function (n) {
        return n.studentId === studentId && n.kind === "scan-attendance" && n.date === a.date; });
      removeWhere(db, "notifications", function (n) {
        return n.studentId === studentId && n.kind === "attendance" && n.date === a.date; });
      if (!prior) notify(db, { audience: "guardian", studentId: studentId, kind: "scan-attendance", date: a.date,
        title: "✅ উপস্থিত: " + student.name,
        body: a.date + " তারিখে" + (a.timeLabel ? " " + a.timeLabel : "") + " " + student.name + " (" + student.className +
          (student.roll ? ", রোল " + (bnNum(Number(student.roll)) || student.roll) : "") + ") মাদ্রাসায় উপস্থিত হয়েছে। " +
          (a.method === "name" ? "নাম খুঁজে হাজিরা নেওয়া হয়েছে।" : "আইডি কার্ড স্ক্যান করে হাজিরা নেওয়া হয়েছে।") });
      var totalActive = db.students.filter(function (s) { return s.status === "active"; }).length;
      var presentToday = db.attendance.filter(function (r) {
        return r.date === a.date && (r.status === "present" || r.status === "late"); }).length;
      return { ok: true, studentId: studentId, studentName: student.name, className: student.className,
        roll: student.roll, alreadyPresent: alreadyPresent, totalActive: totalActive, presentToday: presentToday,
        absentToday: Math.max(0, totalActive - presentToday) };
    },
    scanTeacherAttendance: async function (db, a) {
      var code = str(a.code).trim();
      var tchMatch = code.match(/TCH[-:_]?(\d+)/i);
      var digitGroups = code.match(/\d+/g) || [];
      var teacherId = Number(tchMatch ? tchMatch[1] : digitGroups[digitGroups.length - 1] || "");
      if (!teacherId) throw new Error("কোডটি বোঝা যায়নি — উস্তাদের আইডি কার্ডের QR স্ক্যান করুন বা উস্তাদের কোড নম্বর লিখুন।");
      var teacher = db.teachers.find(function (r) { return r.id === teacherId; });
      if (!teacher) throw new Error("এই কোডের কোনো উস্তাদ পাওয়া যায়নি।");
      if (teacher.status !== "active") throw new Error(teacher.name + " এখন শিক্ষক তালিকায় নেই।");
      var existing = db.teacherAttendance.find(function (r) { return r.teacherId === teacherId && r.date === a.date; });
      var alreadyPresent = !!existing && existing.status === "present";
      if (existing) existing.status = "present";
      else insert(db, "teacherAttendance", { teacherId: teacherId, date: a.date, status: "present" });
      insert(db, "scanEvents", { personType: "teacher", studentId: 0, teacherId: teacherId, date: a.date,
        timeLabel: str(a.timeLabel), method: a.method || "qr" });
      var prior = db.notifications.some(function (n) {
        return n.teacherId === teacherId && n.kind === "teacher-scan-attendance" && n.date === a.date; });
      if (!prior) notify(db, { audience: "teacher", teacherId: teacherId, kind: "teacher-scan-attendance", date: a.date,
        title: "✅ উপস্থিত: " + teacher.name,
        body: a.date + " তারিখে" + (a.timeLabel ? " " + a.timeLabel : "") + " " + teacher.name +
          (teacher.designation ? " (" + teacher.designation + ")" : "") + " মাদ্রাসায় উপস্থিত হয়েছেন। " +
          (a.method === "name" ? "নাম খুঁজে হাজিরা নেওয়া হয়েছে।" : "আইডি কার্ডের QR স্ক্যান করে হাজিরা নেওয়া হয়েছে।") });
      var totalTeachers = db.teachers.filter(function (t) { return t.status === "active"; }).length;
      var presentToday = db.teacherAttendance.filter(function (r) {
        return r.date === a.date && (r.status === "present" || r.status === "late"); }).length;
      return { ok: true, teacherId: teacherId, teacherName: teacher.name, designation: teacher.designation,
        subject: teacher.subject, alreadyPresent: alreadyPresent, totalTeachers: totalTeachers,
        presentToday: presentToday, absentToday: Math.max(0, totalTeachers - presentToday) };
    },
    listScanHistory: async function (db, a) {
      var students = byId(db.students), teachers = byId(db.teachers);
      return { scans: db.scanEvents.filter(function (r) { return r.date === a.date; }).sort(descId).slice(0, 500)
        .map(function (r) {
          var student = students[r.studentId], teacher = teachers[r.teacherId], isTeacher = r.personType === "teacher";
          return { id: r.id, personType: r.personType, studentId: r.studentId, teacherId: r.teacherId,
            personName: isTeacher ? (teacher ? teacher.name : "") : (student ? student.name : ""),
            detail: isTeacher ? [teacher ? teacher.designation : "", teacher ? teacher.subject : ""].filter(Boolean).join(" • ")
              : ((student ? student.className : "") + (student && student.roll ? " • রোল " + student.roll : "")),
            studentName: student ? student.name : "", className: student ? student.className : "",
            roll: student ? student.roll : "", date: r.date, timeLabel: r.timeLabel, method: r.method };
        }) };
    },
    listHolidays: async function (db) {
      return { holidays: db.holidays.slice().sort(function (x, y) { return String(y.date).localeCompare(String(x.date)); })
        .map(function (r) { return { id: r.id, date: r.date, title: r.title }; }) };
    },
    addHoliday: async function (db, a) {
      var title = str(a.title).trim();
      if (!title) throw new Error("ছুটির কারণ আবশ্যক");
      var existing = db.holidays.find(function (r) { return r.date === a.date; });
      if (existing) existing.title = title;
      else insert(db, "holidays", { date: str(a.date), title: title });
      removeWhere(db, "notifications", function (n) { return n.kind === "holiday" && n.date === a.date; });
      notify(db, { audience: "all", kind: "holiday", date: str(a.date), title: "🌙 ছুটি: " + title,
        body: a.date + " তারিখে মাদ্রাসা ছুটি থাকবে (" + title + ")। এই দিনে কারো অনুপস্থিতি ধরা হবে না।" });
      return { ok: true };
    },
    deleteHoliday: async function (db, a) { removeWhere(db, "holidays", function (r) { return r.id === a.id; }); return { ok: true }; }
  });

  async function handleAction(action, args) {
    var fn = Actions[action];
    if (!fn) throw new Error("এই কাজটি পাওয়া যায়নি।");
    var db = loadDb();
    try {
      var result = await fn(db, args || {});
      saveDb(db);
      return result;
    } catch (e) {
      // Persist partial security state (PIN/recovery attempt counters, lockouts)
      // exactly like the server does before throwing.
      try { saveDb(db); } catch (ignored) {}
      throw e;
    }
  }

  /* ---------- fetch interception ---------- */
  var originalFetch = typeof window !== "undefined" && window.fetch ? window.fetch.bind(window) : null;
  function jsonResponse(status, obj) {
    var body = JSON.stringify(obj);
    if (typeof Response !== "undefined") {
      return new Response(body, { status: status, headers: { "content-type": "application/json" } });
    }
    return { ok: status >= 200 && status < 300, status: status,
      json: async function () { return JSON.parse(body); }, text: async function () { return body; } };
  }
  async function localFetch(input, init) {
    var url = typeof input === "string" ? input : (input && input.url) || "";
    if (!/(^|\/)actions(\?|#|$)/.test(url)) {
      if (originalFetch) return originalFetch(input, init);
      throw new Error("network unavailable");
    }
    var payload = {};
    try {
      var bodyText = init && init.body ? String(init.body) : "";
      if (!bodyText && input && typeof input.text === "function") bodyText = await input.clone().text();
      payload = JSON.parse(bodyText || "{}");
    } catch (e) { payload = {}; }
    try {
      var data = await handleAction(payload.action, payload.args || {});
      return jsonResponse(200, { data: data });
    } catch (e) {
      return jsonResponse(400, { error: (e && e.message) || "কিছু ভুল হয়েছে। আবার চেষ্টা করুন।" });
    }
  }
  if (typeof window !== "undefined") {
    window.fetch = localFetch;
    window.__MadrasaLocalBackend = { handleAction: handleAction, sha256Sync: sha256Sync, actions: Object.keys(Actions) };
  }
})();
