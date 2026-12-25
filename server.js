const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const DATA_DIR = path.join(__dirname, 'data');
const STORE_PATH = path.join(DATA_DIR, 'store.json');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DEFAULT_STORE = {
  counter: 1000,
  accounts: [],
  reports: []
};

function loadStore() {
  try {
    if (!fs.existsSync(STORE_PATH)) {
      fs.writeFileSync(STORE_PATH, JSON.stringify(DEFAULT_STORE, null, 2));
      return JSON.parse(JSON.stringify(DEFAULT_STORE));
    }
    const raw = fs.readFileSync(STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      counter: typeof parsed.counter === 'number' ? parsed.counter : 1000,
      accounts: Array.isArray(parsed.accounts) ? parsed.accounts : [],
      reports: Array.isArray(parsed.reports) ? parsed.reports : []
    };
  } catch (err) {
    console.error('Failed to read store.json, using empty store:', err.message);
    return JSON.parse(JSON.stringify(DEFAULT_STORE));
  }
}

function saveStore(store) {
  const tmpPath = STORE_PATH + '.tmp';
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2));
  fs.renameSync(tmpPath, STORE_PATH);
}

function normalizePhone(phone) {
  return String(phone || '').replace(/\D/g, '').slice(-10);
}

function normalizeUsername(u) {
  return String(u || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
}

function normalizeEmail(e) {
  return String(e || '').trim().toLowerCase();
}

function hashSecret(secret, salt) {
  const useSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(secret), useSalt, 64).toString('hex');
  return { salt: useSalt, hash: derived };
}

function verifySecret(secret, salt, expectedHash) {
  if (!secret || !salt || !expectedHash) return false;
  const { hash } = hashSecret(secret, salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(expectedHash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function generateRecoveryKey() {
  const part = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  return `QL-${part()}-${part()}-${part()}`;
}

function generateOtpCode() {
  return String(crypto.randomInt(100000, 1000000));
}

async function sendEmailIfConfigured(toEmail, subject, textBody) {
  const apiKey = process.env.RESEND_API_KEY;
  const fromAddr = process.env.MAIL_FROM || 'QuickLab <onboarding@resend.dev>';
  if (!apiKey || !toEmail) return false;
  try {
    const resp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: fromAddr,
        to: [toEmail],
        subject,
        text: textBody
      })
    });
    return resp.ok;
  } catch (err) {
    console.error('Email delivery failed:', err.message);
    return false;
  }
}

// Active admin sessions: token -> { accountId, expiresAt }
const sessions = new Map();
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

// Pending password reset codes: username -> { code, expiresAt, accountId }
const resetCodes = new Map();
const RESET_TTL_MS = 1000 * 60 * 10; // 10 minutes

// SSE clients for real-time patient updates
const sseClients = new Set();

function broadcastEvent(eventName, payload) {
  const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of sseClients) {
    try {
      client.res.write(data);
    } catch (_) {
      sseClients.delete(client);
    }
  }
}

function createSession(accountId) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { accountId, expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const sess = sessions.get(token);
  if (!sess || sess.expiresAt < Date.now()) {
    if (sess) sessions.delete(token);
    return res.status(401).json({ error: 'Unauthorized. Please sign in.' });
  }
  const store = loadStore();
  const account = store.accounts.find(a => a.id === sess.accountId);
  if (!account) {
    sessions.delete(token);
    return res.status(401).json({ error: 'Account not found. Please sign in again.' });
  }
  req.adminToken = token;
  req.account = account;
  next();
}

function publicHospitalInfo(account) {
  const s = (account && account.settings) || {};
  return {
    hospitalName: s.hospitalName || 'QuickLab',
    tagline: s.tagline || 'Clinical Pathology & Blood Testing Center',
    address: s.address || '',
    phone: s.phone || '',
    email: s.email || '',
    regNumber: s.regNumber || '',
    pathologistName: s.pathologistName || '',
    pathologistTitle: s.pathologistTitle || 'MD (Pathology) / Authorized Signatory'
  };
}

function attachHospitalToReport(report, accounts) {
  const owner = accounts.find(a => a.id === report.ownerId);
  return {
    ...report,
    hospital: publicHospitalInfo(owner)
  };
}

// Support both /public subfolder and flat root uploads (e.g. Android GitHub upload)
// without ever exposing server.js or data/store.json
const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public', 'index.html'))
  ? path.join(__dirname, 'public')
  : __dirname;

app.use(express.json({ limit: '2mb' }));

// Serve only whitelisted frontend assets safely
const ALLOWED_ASSETS = new Set(['styles.css', 'manifest.json', 'icon.svg']);
app.get('/:asset', (req, res, next) => {
  if (ALLOWED_ASSETS.has(req.params.asset)) {
    return res.sendFile(path.join(PUBLIC_DIR, req.params.asset));
  }
  next();
});

// Dynamic robots.txt and sitemap.xml for Google Search Console (keeps /admin & /api private)
app.get('/robots.txt', (req, res) => {
  const host = req.get('x-forwarded-host') || req.get('host');
  const proto = (req.get('x-forwarded-proto') || req.protocol || 'https').split(',')[0].trim();
  const baseUrl = `${proto}://${host}`;
  res.type('text/plain').send(
    `User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\n\nSitemap: ${baseUrl}/sitemap.xml\n`
  );
});

app.get('/sitemap.xml', (req, res) => {
  const host = req.get('x-forwarded-host') || req.get('host');
  const proto = (req.get('x-forwarded-proto') || req.protocol || 'https').split(',')[0].trim();
  const baseUrl = `${proto}://${host}`;
  const today = new Date().toISOString().slice(0, 10);
  res.type('application/xml').send(
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    `  <url>\n` +
    `    <loc>${baseUrl}/</loc>\n` +
    `    <lastmod>${today}</lastmod>\n` +
    `    <changefreq>daily</changefreq>\n` +
    `    <priority>1.0</priority>\n` +
    `  </url>\n` +
    `</urlset>\n`
  );
});

// Explicit routes for strict separation
app.get('/', (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.get('/admin', (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'admin.html'));
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'QuickLab', version: '3.0.0' });
});

// ==================== PATIENT PUBLIC APIs ====================

// Real-time SSE stream for patients
app.get('/api/events', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const client = {
    res,
    phone: normalizePhone(req.query.phone),
    reportId: String(req.query.reportId || '').trim().toUpperCase()
  };
  sseClients.add(client);
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);

  const keepAlive = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (_) {}
  }, 25000);

  req.on('close', () => {
    clearInterval(keepAlive);
    sseClients.delete(client);
  });
});

// Patient lookup by mobile number or Report ID
app.get('/api/patient/reports', (req, res) => {
  const phone = normalizePhone(req.query.phone);
  const reportId = String(req.query.reportId || '').trim().toUpperCase();
  if (!phone && !reportId) {
    return res.status(400).json({ error: 'Enter a mobile number or Report ID.' });
  }
  const store = loadStore();
  const matches = store.reports
    .filter(r => {
      if (reportId && String(r.reportId || '').toUpperCase() === reportId) return true;
      if (phone && normalizePhone(r.patientPhone) === phone) return true;
      return false;
    })
    .sort((a, b) => new Date(b.updatedAt) - new Date(a.updatedAt))
    .map(r => attachHospitalToReport(r, store.accounts));

  res.json({ reports: matches });
});

// Direct single-report lookup by Report ID
app.get('/api/patient/report/:reportId', (req, res) => {
  const reportId = String(req.params.reportId || '').trim().toUpperCase();
  const store = loadStore();
  const report = store.reports.find(r => String(r.reportId || '').toUpperCase() === reportId);
  if (!report) {
    return res.status(404).json({ error: 'Report not found.' });
  }
  res.json({ report: attachHospitalToReport(report, store.accounts) });
});

// ==================== ADMIN ACCOUNT AUTH APIs ====================

// Create new Hospital Admin Account (multi-user, unique username, no default PIN)
app.post('/api/admin/register', (req, res) => {
  const username = normalizeUsername(req.body.username);
  const password = String(req.body.password || '');
  const hospitalName = String(req.body.hospitalName || '').trim();
  const email = normalizeEmail(req.body.email);
  const mobile = normalizePhone(req.body.mobile);

  if (!username || username.length < 3 || username.length > 32) {
    return res.status(400).json({ error: 'Username must be 3–32 characters (letters, numbers, ., _, -).' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters long.' });
  }
  if (!hospitalName) {
    return res.status(400).json({ error: 'Hospital or Lab Name is required.' });
  }
  if (!email || !email.includes('@')) {
    return res.status(400).json({ error: 'A valid recovery email address is required.' });
  }
  if (mobile.length < 10) {
    return res.status(400).json({ error: 'A valid 10-digit recovery mobile number is required.' });
  }

  const store = loadStore();
  if (store.accounts.some(a => a.username === username)) {
    return res.status(409).json({ error: 'That username is already taken. Please choose another unique username.' });
  }

  const pw = hashSecret(password);
  const recoveryKey = generateRecoveryKey();
  const rk = hashSecret(recoveryKey);
  const now = new Date().toISOString();

  const account = {
    id: crypto.randomUUID(),
    username,
    email,
    mobile,
    passwordSalt: pw.salt,
    passwordHash: pw.hash,
    recoverySalt: rk.salt,
    recoveryHash: rk.hash,
    createdAt: now,
    settings: {
      hospitalName,
      tagline: 'Clinical Pathology & Blood Testing Center',
      address: '',
      phone: req.body.mobile ? String(req.body.mobile).trim() : '',
      email,
      regNumber: '',
      pathologistName: '',
      pathologistTitle: 'MD (Pathology) / Authorized Signatory'
    }
  };

  store.accounts.push(account);
  saveStore(store);

  const token = createSession(account.id);
  res.status(201).json({
    token,
    recoveryKey,
    account: {
      username: account.username,
      email: account.email,
      mobile: account.mobile,
      settings: publicHospitalInfo(account)
    }
  });
});

// Admin Sign In (Username + Password)
app.post('/api/admin/login', (req, res) => {
  const username = normalizeUsername(req.body.username);
  const password = String(req.body.password || '');
  if (!username || !password) {
    return res.status(400).json({ error: 'Enter both username and password.' });
  }

  const store = loadStore();
  const account = store.accounts.find(a => a.username === username);
  if (!account || !verifySecret(password, account.passwordSalt, account.passwordHash)) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }

  const token = createSession(account.id);
  res.json({
    token,
    account: {
      username: account.username,
      email: account.email,
      mobile: account.mobile,
      settings: publicHospitalInfo(account)
    }
  });
});

app.post('/api/admin/logout', requireAdmin, (req, res) => {
  sessions.delete(req.adminToken);
  res.json({ ok: true });
});

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({
    account: {
      username: req.account.username,
      email: req.account.email,
      mobile: req.account.mobile,
      settings: publicHospitalInfo(req.account)
    }
  });
});

// Forgot Username (verify using registered email + mobile)
app.post('/api/admin/forgot-username', async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const mobile = normalizePhone(req.body.mobile);
  if (!email || mobile.length < 10) {
    return res.status(400).json({ error: 'Enter both your registered email and 10-digit mobile number.' });
  }

  const store = loadStore();
  const matches = store.accounts.filter(a => a.email === email && a.mobile === mobile);
  if (!matches.length) {
    return res.status(404).json({ error: 'No account matched that email and mobile number.' });
  }

  const usernames = matches.map(a => a.username);
  const emailed = await sendEmailIfConfigured(
    email,
    'QuickLab — Your Admin Username',
    `Your QuickLab admin username(s): ${usernames.join(', ')}`
  );

  res.json({
    usernames,
    emailed,
    message: emailed
      ? 'Your username has been sent to your registered email and is also shown below.'
      : 'Account verified! Your username is shown below.'
  });
});

// Forgot Password Step 1: Request 6-digit verification code
app.post('/api/admin/forgot-password/request', async (req, res) => {
  const username = normalizeUsername(req.body.username);
  const mobile = normalizePhone(req.body.mobile);
  const recoveryKey = String(req.body.recoveryKey || '').trim().toUpperCase();

  if (!username) {
    return res.status(400).json({ error: 'Enter your username.' });
  }

  const store = loadStore();
  const account = store.accounts.find(a => a.username === username);
  if (!account) {
    return res.status(404).json({ error: 'No account found with that username.' });
  }

  const code = generateOtpCode();
  resetCodes.set(username, {
    code,
    accountId: account.id,
    expiresAt: Date.now() + RESET_TTL_MS
  });

  const emailed = await sendEmailIfConfigured(
    account.email,
    'QuickLab — Password Reset Code',
    `Hello ${account.username},\n\nYour QuickLab password reset code is: ${code}\nThis code expires in 10 minutes.`
  );

  if (emailed) {
    return res.json({
      sentViaEmail: true,
      message: `A 6-digit reset code has been sent to your registered email (${account.email}).`
    });
  }

  // Fallback when email API key is not configured: verify mobile + recovery key to issue the code securely
  const mobileMatches = mobile && account.mobile === mobile;
  const keyMatches = recoveryKey && verifySecret(recoveryKey, account.recoverySalt, account.recoveryHash);

  if (mobileMatches && keyMatches) {
    return res.json({
      sentViaEmail: false,
      verifiedLocally: true,
      resetCode: code,
      message: 'Identity verified via Recovery Key and Mobile Number. Use this 6-digit code to set a new password.'
    });
  }

  return res.status(400).json({
    needsRecoveryKey: true,
    error: 'Email delivery is not configured on this server. Enter your registered Mobile Number and Recovery Key (saved when you created the account) to generate your 6-digit reset code.'
  });
});

// Forgot Password Step 2: Verify 6-digit code & set new password
app.post('/api/admin/forgot-password/reset', (req, res) => {
  const username = normalizeUsername(req.body.username);
  const code = String(req.body.code || '').trim();
  const newPassword = String(req.body.newPassword || '');

  if (!username || !code) {
    return res.status(400).json({ error: 'Enter your username and 6-digit verification code.' });
  }
  if (newPassword.length < 6) {
    return res.status(400).json({ error: 'New password must be at least 6 characters long.' });
  }

  const pending = resetCodes.get(username);
  if (!pending || pending.expiresAt < Date.now()) {
    resetCodes.delete(username);
    return res.status(400).json({ error: 'Verification code expired or not requested. Please request a new code.' });
  }
  if (pending.code !== code) {
    return res.status(400).json({ error: 'Incorrect verification code.' });
  }

  const store = loadStore();
  const account = store.accounts.find(a => a.id === pending.accountId);
  if (!account) {
    return res.status(404).json({ error: 'Account not found.' });
  }

  const pw = hashSecret(newPassword);
  account.passwordSalt = pw.salt;
  account.passwordHash = pw.hash;
  saveStore(store);
  resetCodes.delete(username);

  res.json({ ok: true, message: 'Password updated! You can now sign in with your new password.' });
});

// ==================== ADMIN PROTECTED APIs (PER-ACCOUNT ISOLATED) ====================

app.get('/api/admin/reports', requireAdmin, (req, res) => {
  const store = loadStore();
  const mine = store.reports
    .filter(r => r.ownerId === req.account.id)
    .sort((a, b) => new Date(b.updatedAt) - new Date(a.updatedAt));
  res.json({
    reports: mine,
    settings: publicHospitalInfo(req.account)
  });
});

app.post('/api/admin/reports', requireAdmin, (req, res) => {
  const body = req.body || {};
  const patientName = String(body.patientName || '').trim();
  const patientPhone = String(body.patientPhone || '').trim();
  const testCategory = String(body.testCategory || '').trim();

  if (!patientName || !patientPhone || !testCategory) {
    return res.status(400).json({ error: 'Patient Name, Mobile Number, and Blood Test Name are required.' });
  }

  const store = loadStore();
  store.counter += 1;
  const now = new Date().toISOString();
  const year = new Date().getFullYear();

  const report = {
    id: crypto.randomUUID(),
    ownerId: req.account.id,
    reportId: `LAB-${year}-${store.counter}`,
    patientName,
    patientPhone,
    patientAge: String(body.patientAge || '').trim(),
    patientGender: String(body.patientGender || 'Male').trim(),
    referredBy: String(body.referredBy || 'Self').trim(),
    testCategory,
    sampleDate: String(body.sampleDate || now.slice(0, 10)),
    reportDate: String(body.reportDate || now.slice(0, 10)),
    status: String(body.status || 'Report Ready'),
    parameters: Array.isArray(body.parameters) ? body.parameters : [],
    doctorRemarks: String(body.doctorRemarks || '').trim(),
    createdAt: now,
    updatedAt: now
  };

  store.reports.unshift(report);
  saveStore(store);

  const enriched = attachHospitalToReport(report, store.accounts);
  broadcastEvent('report_updated', {
    reportId: report.reportId,
    phone: normalizePhone(report.patientPhone),
    status: report.status,
    report: enriched
  });

  res.status(201).json({ report: enriched });
});

app.put('/api/admin/reports/:id', requireAdmin, (req, res) => {
  const store = loadStore();
  const idx = store.reports.findIndex(r => r.id === req.params.id && r.ownerId === req.account.id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Report not found.' });
  }

  const existing = store.reports[idx];
  const body = req.body || {};
  const updated = {
    ...existing,
    patientName: body.patientName !== undefined ? String(body.patientName).trim() : existing.patientName,
    patientPhone: body.patientPhone !== undefined ? String(body.patientPhone).trim() : existing.patientPhone,
    patientAge: body.patientAge !== undefined ? String(body.patientAge).trim() : existing.patientAge,
    patientGender: body.patientGender !== undefined ? String(body.patientGender).trim() : existing.patientGender,
    referredBy: body.referredBy !== undefined ? String(body.referredBy).trim() : existing.referredBy,
    testCategory: body.testCategory !== undefined ? String(body.testCategory).trim() : existing.testCategory,
    sampleDate: body.sampleDate !== undefined ? String(body.sampleDate) : existing.sampleDate,
    reportDate: body.reportDate !== undefined ? String(body.reportDate) : existing.reportDate,
    status: body.status !== undefined ? String(body.status) : existing.status,
    parameters: Array.isArray(body.parameters) ? body.parameters : existing.parameters,
    doctorRemarks: body.doctorRemarks !== undefined ? String(body.doctorRemarks).trim() : existing.doctorRemarks,
    updatedAt: new Date().toISOString()
  };

  store.reports[idx] = updated;
  saveStore(store);

  const enriched = attachHospitalToReport(updated, store.accounts);
  broadcastEvent('report_updated', {
    reportId: updated.reportId,
    phone: normalizePhone(updated.patientPhone),
    status: updated.status,
    report: enriched
  });

  res.json({ report: enriched });
});

app.delete('/api/admin/reports/:id', requireAdmin, (req, res) => {
  const store = loadStore();
  const idx = store.reports.findIndex(r => r.id === req.params.id && r.ownerId === req.account.id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Report not found.' });
  }
  const [removed] = store.reports.splice(idx, 1);
  saveStore(store);
  res.json({ ok: true, deletedId: removed.id });
});

app.put('/api/admin/settings', requireAdmin, (req, res) => {
  const store = loadStore();
  const account = store.accounts.find(a => a.id === req.account.id);
  if (!account) return res.status(404).json({ error: 'Account not found.' });

  const b = req.body || {};
  account.settings = {
    hospitalName: String(b.hospitalName || account.settings.hospitalName || 'QuickLab').trim(),
    tagline: String(b.tagline || '').trim(),
    address: String(b.address || '').trim(),
    phone: String(b.phone || '').trim(),
    email: String(b.email || '').trim(),
    regNumber: String(b.regNumber || '').trim(),
    pathologistName: String(b.pathologistName || '').trim(),
    pathologistTitle: String(b.pathologistTitle || '').trim()
  };

  if (b.newPassword) {
    if (!verifySecret(String(b.currentPassword || ''), account.passwordSalt, account.passwordHash)) {
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }
    if (String(b.newPassword).length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters.' });
    }
    const pw = hashSecret(String(b.newPassword));
    account.passwordSalt = pw.salt;
    account.passwordHash = pw.hash;
  }

  saveStore(store);
  res.json({ settings: publicHospitalInfo(account) });
});

app.listen(PORT, () => {
  console.log(`QuickLab server running on port ${PORT}`);
});