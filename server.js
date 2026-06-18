/**
 * NIFTY OPTION PRO — Unified Backend (Groww + Angel One)
 * Deploy FREE on Render.com (Web Service, Node 18+)
 *
 * Why this exists:
 *  - Groww gives full option-chain (OI + Greeks) per strike — no NSE scraping needed.
 *  - Angel One gives Greeks/quotes/positions as a second source + portfolio.
 *  - Both APIs expect server-side bots (that's their business model), so no
 *    datacenter-IP blocking like NSE's public site has.
 *
 * ENV VARS (set in Render dashboard, Settings → Environment):
 *   GROWW_API_KEY        Groww Cloud API key
 *   GROWW_TOTP_SECRET    Base32 TOTP secret from Groww Cloud → Generate TOTP Token
 *                         (leave blank to use checksum flow instead)
 *   GROWW_SECRET         Groww Cloud API secret (only needed if not using TOTP)
 *   ANGEL_API_KEY        From smartapi.angelone.in
 *   ANGEL_CLIENT_ID      Angel One login ID
 *   ANGEL_MPIN           Angel One 4-digit PIN
 *   ANGEL_TOTP_SECRET    Base32 secret from Angel app → Profile → Security → TOTP
 *   PORT                 Render sets this automatically
 *
 * If Groww's checksum/TOTP flow ever returns "approval required", Groww needs
 * a one-time manual click on https://groww.in/trade-api/api-keys — this is a
 * Groww-side limit, not something this server can bypass.
 */

const express = require('express');
const cors = require('cors');
const axios = require('axios');
const speakeasy = require('speakeasy');
const crypto = require('crypto');

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json());

const CFG = {
  groww: {
    apiKey: process.env.GROWW_API_KEY || '',
    totpSecret: process.env.GROWW_TOTP_SECRET || '',
    totpApiKey: process.env.GROWW_TOTP_API_KEY || '',
    secret: process.env.GROWW_SECRET || '',
    manualToken: process.env.GROWW_ACCESS_TOKEN || '',
  },
  angel: {
    apiKey: process.env.ANGEL_API_KEY || '',
    clientId: process.env.ANGEL_CLIENT_ID || '',
    mpin: process.env.ANGEL_MPIN || '',
    totpSecret: process.env.ANGEL_TOTP_SECRET || '',
  },
};

const GROWW_BASE = 'https://api.groww.in/v1';
const ANGEL_BASE = 'https://apiconnect.angelone.in';

// ─────────────────────────────────────────────────────────────────────────
// SESSION STATE (single-user, in-memory — fine for personal dashboards)
// ─────────────────────────────────────────────────────────────────────────
const sess = {
  groww: { token: null, exp: 0 },
  angel: { jwt: null, feed: null, exp: 0 },
};

function genTOTP(secret, label) {
  const clean = String(secret || '').replace(/\s/g, '').toUpperCase();
  if (!/^[A-Z2-7]+=*$/.test(clean)) {
    throw new Error(
      `${label || 'TOTP secret'} doesn't look like a real TOTP secret (should be only ` +
      `letters A-Z and digits 2-7, no dots or dashes). Looks like an API key/token got ` +
      `pasted into the TOTP box instead — go back to "Generate TOTP Token" and copy that value.`
    );
  }
  return speakeasy.totp({ secret: clean, encoding: 'base32' });
}

// ─────────────────────────────────────────────────────────────────────────
// GROWW AUTH
// ─────────────────────────────────────────────────────────────────────────
let growwCooldownUntil = 0;

async function growwLogin() {
  // Manual Access Token (copy-pasted from Groww's website directly) — simplest
  // path, guaranteed to work, just needs re-pasting once a day (~6 AM reset).
  if (CFG.groww.manualToken) return CFG.groww.manualToken;

  if (Date.now() < growwCooldownUntil) {
    const waitMin = Math.ceil((growwCooldownUntil - Date.now()) / 60000);
    throw new Error(`Groww rate-limited earlier — waiting it out, ~${waitMin} min left. Not retrying automatically to avoid making it worse.`);
  }

  let body, authKey;
  if (CFG.groww.totpSecret) {
    body = { key_type: 'totp', totp: genTOTP(CFG.groww.totpSecret, 'Groww TOTP Secret') };
    // Groww's TOTP flow authenticates with the token from the separate "TOTP"
    // entry on the dashboard, NOT the regular API Key — using the wrong one
    // here is exactly what produces a Groww-side "Invalid type provided" error.
    authKey = CFG.groww.totpApiKey || CFG.groww.apiKey;
    if (!authKey) throw new Error('Set Groww TOTP Token or API Key on server');
  } else if (CFG.groww.secret) {
    const ts = Math.floor(Date.now() / 1000).toString();
    const checksum = crypto.createHash('sha256').update(CFG.groww.secret + ts).digest('hex');
    body = { key_type: 'approval', checksum, timestamp: ts };
    authKey = CFG.groww.apiKey;
    if (!authKey) throw new Error('GROWW_API_KEY not set on server');
  } else {
    throw new Error('Set GROWW_TOTP_SECRET or GROWW_SECRET on server');
  }

  const r = await axios.post(`${GROWW_BASE}/token/api/access`, body, {
    headers: { Authorization: `Bearer ${authKey}`, 'Content-Type': 'application/json' },
    validateStatus: () => true,
  });
  if (r.status === 429) {
    growwCooldownUntil = Date.now() + 10 * 60 * 1000; // back off 10 min, don't hammer further
    throw new Error('Groww login failed: ' + JSON.stringify(r.data));
  }
  if (r.status !== 200 || !r.data?.token) {
    throw new Error('Groww login failed: ' + JSON.stringify(r.data));
  }
  sess.groww.token = r.data.token;
  // Groww tokens are daily; refresh 5 min early
  sess.groww.exp = Date.now() + 23 * 60 * 60 * 1000;
  return sess.groww.token;
}

function growwHeaders(token) {
  return { Authorization: `Bearer ${token}`, Accept: 'application/json', 'X-API-VERSION': '1.0' };
}

async function growwGet(path, params) {
  const token = await growwLogin();
  const r = await axios.get(`${GROWW_BASE}${path}`, { params, headers: growwHeaders(token), validateStatus: () => true });
  if (r.status === 401) {
    if (CFG.groww.manualToken) {
      throw new Error('Groww Access Token has expired (resets ~6 AM daily) — go to /setup and paste a fresh one');
    }
    sess.groww.token = null;
    const t2 = await growwLogin();
    const r2 = await axios.get(`${GROWW_BASE}${path}`, { params, headers: growwHeaders(t2), validateStatus: () => true });
    if (r2.status === 401) throw new Error('Groww still rejecting after re-login (401) — check key/secret/TOTP values at /setup');
    return r2.data;
  }
  return r.data;
}

// ─────────────────────────────────────────────────────────────────────────
// ANGEL ONE AUTH
// ─────────────────────────────────────────────────────────────────────────
function angelHeaders(jwt) {
  return {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-UserType': 'USER',
    'X-SourceID': 'WEB',
    'X-ClientLocalIP': '127.0.0.1',
    'X-ClientPublicIP': '127.0.0.1',
    'X-MACAddress': '00:00:00:00:00:00',
    'X-PrivateKey': CFG.angel.apiKey,
    ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
  };
}

async function angelLogin() {
  if (sess.angel.jwt && Date.now() < sess.angel.exp) return sess.angel.jwt;
  if (!CFG.angel.apiKey || !CFG.angel.clientId || !CFG.angel.mpin || !CFG.angel.totpSecret) {
    throw new Error('ANGEL_API_KEY / ANGEL_CLIENT_ID / ANGEL_MPIN / ANGEL_TOTP_SECRET not all set on server');
  }
  const totp = genTOTP(CFG.angel.totpSecret, 'Angel TOTP Secret');
  const r = await axios.post(
    `${ANGEL_BASE}/rest/auth/angelbroking/user/v1/loginByPassword`,
    { clientcode: CFG.angel.clientId, password: CFG.angel.mpin, totp },
    { headers: angelHeaders(null), validateStatus: () => true }
  );
  if (!r.data?.status || !r.data?.data?.jwtToken) {
    throw new Error('Angel login failed: ' + JSON.stringify(r.data));
  }
  sess.angel.jwt = r.data.data.jwtToken;
  sess.angel.feed = r.data.data.feedToken;
  // Angel JWT dies at midnight IST — refresh after 20h to be safe
  sess.angel.exp = Date.now() + 20 * 60 * 60 * 1000;
  return sess.angel.jwt;
}

async function angelGet(path, params) {
  const jwt = await angelLogin();
  const r = await axios.get(`${ANGEL_BASE}${path}`, { params, headers: angelHeaders(jwt), validateStatus: () => true });
  return r.data;
}

// ─────────────────────────────────────────────────────────────────────────
// ROUTES — GROWW
// ─────────────────────────────────────────────────────────────────────────
app.get('/api/groww/option-chain', async (req, res) => {
  try {
    const { underlying = 'NIFTY', expiry } = req.query;
    if (!expiry) return res.status(400).json({ error: 'expiry (YYYY-MM-DD) required' });
    const data = await growwGet(`/option-chain/exchange/NSE/underlying/${underlying}`, { expiry_date: expiry });
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/groww/quote', async (req, res) => {
  try {
    const { symbol = 'NIFTY', segment = 'CASH' } = req.query;
    const data = await growwGet('/live-data/quote', { exchange: 'NSE', segment, trading_symbol: symbol });
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/groww/positions', async (req, res) => {
  try {
    const data = await growwGet('/positions/user', { segment: 'FNO' });
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/groww/historical', async (req, res) => {
  try {
    const { symbol = 'NIFTY', days = 6 } = req.query;
    const end = new Date();
    const start = new Date(Date.now() - days * 86400000);
    const fmt = (d) => d.toISOString().slice(0, 19).replace('T', ' ');
    // Old /historical/candle/range is Groww-deprecated ("will NOT work in the
    // future" per docs) — using current /historical/candles endpoint instead.
    const data = await growwGet('/historical/candles', {
      exchange: 'NSE', segment: 'CASH', groww_symbol: `NSE-${symbol}`,
      start_time: fmt(start), end_time: fmt(end), candle_interval: '1day',
    });
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─────────────────────────────────────────────────────────────────────────
// ROUTES — ANGEL ONE
// ─────────────────────────────────────────────────────────────────────────
app.get('/api/angel/greeks', async (req, res) => {
  try {
    const { symbol = 'NIFTY', expiry } = req.query;
    if (!expiry) return res.status(400).json({ error: 'expiry (e.g. 25JUN2026) required' });
    const data = await angelGet('/rest/secure/angelbroking/marketData/v1/option-greek', { name: symbol, expirydate: expiry });
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/angel/positions', async (req, res) => {
  try {
    const data = await angelGet('/rest/secure/angelbroking/order/v1/getPosition', {});
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/angel/profile', async (req, res) => {
  try {
    const data = await angelGet('/rest/secure/angelbroking/user/v1/getProfile', {});
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─────────────────────────────────────────────────────────────────────────
// EXPIRIES — pulled from Groww's public instrument master (no auth needed),
// so the dropdown always reflects whatever expiry convention NSE/Groww use
// right now instead of us guessing Thursday vs Tuesday.
// ─────────────────────────────────────────────────────────────────────────
let instrCache = { rows: null, ts: 0 };
async function getInstrumentRows() {
  if (instrCache.rows && Date.now() - instrCache.ts < 6 * 60 * 60 * 1000) return instrCache.rows;
  const r = await axios.get('https://growwapi-assets.groww.in/instruments/instrument.csv', { responseType: 'text' });
  const lines = r.data.split('\n');
  const header = lines[0].split(',').map(h => h.trim());
  const idx = (name) => header.indexOf(name);
  const iUnd = idx('underlying_symbol'), iSeg = idx('segment'), iExp = idx('expiry_date'), iSym = idx('trading_symbol');
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split(',');
    if (cols.length < header.length) continue;
    if (cols[iSeg] === 'FNO' && cols[iUnd]) rows.push({ underlying: cols[iUnd], expiry: cols[iExp], symbol: cols[iSym] });
  }
  instrCache = { rows, ts: Date.now() };
  return rows;
}

app.get('/api/groww/expiries', async (req, res) => {
  try {
    const { underlying = 'NIFTY' } = req.query;
    const rows = await getInstrumentRows();
    const set = new Set(rows.filter(r => r.underlying === underlying).map(r => r.expiry));
    const list = [...set].filter(Boolean).sort((a, b) => new Date(a) - new Date(b));
    res.json({ underlying, expiries: list });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─────────────────────────────────────────────────────────────────────────
// SETUP PAGE — enter/test API keys from a browser form. No code, no Render
// dashboard needed. Open: https://<your-backend>.onrender.com/setup
// Stored in memory only — if the server restarts (rare once the keep-alive
// pinger is set up), reopen this page and hit "Save All" once again; this
// browser remembers what you typed so it's a single click, not retyping.
// ─────────────────────────────────────────────────────────────────────────
app.post('/api/config', (req, res) => {
  const b = req.body || {};
  const set = (obj, key, val) => { if (val !== undefined && val !== null) obj[key] = String(val).trim(); };
  set(CFG.groww, 'apiKey', b.groww_api_key);
  set(CFG.groww, 'totpSecret', b.groww_totp_secret);
  set(CFG.groww, 'totpApiKey', b.groww_totp_api_key);
  set(CFG.groww, 'secret', b.groww_secret);
  set(CFG.groww, 'manualToken', b.groww_manual_token);
  set(CFG.angel, 'apiKey', b.angel_api_key);
  set(CFG.angel, 'clientId', b.angel_client_id);
  set(CFG.angel, 'mpin', b.angel_mpin);
  set(CFG.angel, 'totpSecret', b.angel_totp_secret);
  // Force fresh login next call since creds just changed.
  sess.groww.token = null; sess.groww.exp = 0;
  sess.angel.jwt = null; sess.angel.exp = 0;
  res.json({ ok: true });
});

app.get('/api/config/status', (req, res) => res.json({
  groww_api_key: !!CFG.groww.apiKey,
  groww_totp_secret: !!CFG.groww.totpSecret,
  groww_totp_api_key: !!CFG.groww.totpApiKey,
  groww_secret: !!CFG.groww.secret,
  groww_manual_token: !!CFG.groww.manualToken,
  angel_api_key: !!CFG.angel.apiKey,
  angel_client_id: !!CFG.angel.clientId,
  angel_mpin: !!CFG.angel.mpin,
  angel_totp_secret: !!CFG.angel.totpSecret,
}));

app.get('/api/test/groww', async (req, res) => {
  try {
    await growwLogin();
    const d = await growwGet('/live-data/quote', { exchange: 'NSE', segment: 'CASH', trading_symbol: 'NIFTY' });
    if (!d || d.status !== 'SUCCESS') throw new Error('Logged in, but data call failed: ' + JSON.stringify(d).slice(0, 200));
    res.json({ ok: true, message: `Groww OK ✓ — NIFTY spot right now: ${d.payload?.last_price ?? '?'}` });
  } catch (e) { res.json({ ok: false, message: e.message }); }
});

app.get('/api/test/angel', async (req, res) => {
  try {
    await angelLogin();
    const d = await angelGet('/rest/secure/angelbroking/user/v1/getProfile', {});
    if (!d || d.status !== true) throw new Error('Logged in, but profile call failed: ' + JSON.stringify(d).slice(0, 200));
    res.json({ ok: true, message: `Angel OK ✓ — connected as ${d.data?.name ?? d.data?.clientcode ?? 'account confirmed'}` });
  } catch (e) { res.json({ ok: false, message: e.message }); }
});

const SETUP_HTML = `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nifty Backend Setup</title>
<style>
  body{background:#0b0e14;color:#e6e8ee;font-family:system-ui,Segoe UI,Arial;max-width:560px;margin:0 auto;padding:20px 16px 60px}
  h1{font-size:20px;margin:8px 0 4px}
  p.sub{color:#8b93a7;font-size:13px;margin:0 0 20px}
  .grp{background:#141925;border:1px solid #232a3a;border-radius:10px;padding:14px 16px;margin-bottom:14px}
  .grp h2{font-size:14px;color:#9fb3ff;margin:0 0 10px}
  label{display:block;font-size:12px;color:#aab2c5;margin:10px 0 4px}
  input{width:100%;box-sizing:border-box;background:#0b0e14;border:1px solid #2a3142;color:#e6e8ee;border-radius:7px;padding:10px 11px;font-size:14px}
  input:focus{outline:none;border-color:#5b7cff}
  .hint{font-size:11px;color:#6b7280;margin-top:3px}
  button{font-size:15px;font-weight:600;border:none;border-radius:8px;padding:13px 18px;cursor:pointer;width:100%}
  .save{background:#5b7cff;color:#fff;margin-top:6px}
  .test{background:#232a3a;color:#cfd5e6;margin-top:8px;font-size:13px;padding:10px}
  .row2{display:flex;gap:8px}
  .row2 button{margin-top:8px}
  .status{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0 0}
  .pill{font-size:11px;padding:4px 9px;border-radius:20px;background:#232a3a;color:#9aa3b8}
  .pill.on{background:#16331f;color:#5fd97a}
  .toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#1b2233;border:1px solid #2a3142;padding:10px 18px;border-radius:8px;font-size:13px;display:none}
  .res{font-size:13px;margin-top:8px;padding:9px 11px;border-radius:7px;display:none}
  .res.ok{background:#0f2a17;color:#5fd97a;display:block}
  .res.bad{background:#2a1414;color:#ff8a8a;display:block}
</style></head><body>
<h1>⚙️ Nifty Backend — Setup &amp; Test</h1>
<p class="sub">Fill keys → Save All → Test. No code, no Render dashboard needed.</p>

<div class="grp"><h2>Currently configured on server</h2>
  <div class="status" id="status">loading…</div>
</div>

<div class="grp" style="border-color:#3a4a2a"><h2 style="color:#9fdb7a">⚡ Manual Access Token — easiest, use this first</h2>
  <label>Access Token</label><input id="g_manual" placeholder="paste the Access Token from Groww's API key dashboard">
  <div class="hint">groww.in/trade-api/api-keys → click any key → "Access Token" box → copy → paste here. Resets ~6 AM daily — when option chain stops loading in the morning, just come back here and paste a fresh one. No checksum, no TOTP, just works.</div>
</div>

<div class="grp"><h2>Groww</h2>
  <label>API Key</label><input id="g_key" placeholder="paste Groww API key">
  <div class="hint">groww.in/trade-api/api-keys → Generate API key → copy the value labeled "API Key"</div>
  <label>TOTP Token (the key, not the secret) — only needed if using TOTP below</label><input id="g_totp_key" placeholder="from the SEPARATE 'Generate TOTP Token' entry — different value than API Key above">
  <div class="hint">Important: Groww's TOTP login needs ITS OWN token as the auth key, not your regular API Key. On the API key dashboard, open the entry with type "TOTP" (not the API key+secret one) and copy its token value here.</div>
  <label>TOTP Secret — preferred, use this one</label><input id="g_totp" placeholder="e.g. ABCDEFGHIJKLMNOPQRSTUVWXYZ234567">
  <div class="hint">Same TOTP entry → the short value below the QR code. Shape: all CAPS letters, ~32 characters, no spaces.</div>
  <label>OR Secret — skip this, leave blank if TOTP above is filled</label><input id="g_secret" placeholder="only if NOT using TOTP">
  <div class="hint">This is the value labeled "Secret" next to your API Key (different from the TOTP one above). Only fill this if you didn't generate a TOTP token.</div>
  <button class="test" onclick="testOne('groww')">Test Groww</button>
  <div class="res" id="r_groww"></div>
</div>

<div class="grp"><h2>Angel One</h2>
  <label>API Key</label><input id="a_key" placeholder="from smartapi.angelone.in">
  <label>Client ID</label><input id="a_client" placeholder="e.g. A123456 (your Angel login ID)">
  <label>MPIN</label><input id="a_mpin" placeholder="4-digit PIN" type="password">
  <label>TOTP Secret</label><input id="a_totp" placeholder="e.g. ABCDEFGHIJKLMNOPQRSTUVWXYZ234567">
  <div class="hint">Angel One app → Profile → Settings → look for "TOTP"/external authenticator setup → copy the manual setup key (NOT the 6-digit code, the long letters-only key). Same shape as Groww's TOTP above.</div>
  <button class="test" onclick="testOne('angel')">Test Angel</button>
  <div class="res" id="r_angel"></div>
</div>

<button class="save" onclick="saveAll()">💾 Save All</button>
<div class="toast" id="toast"></div>

<script>
const ids = {g_manual:'groww_manual_token', g_key:'groww_api_key',g_totp:'groww_totp_secret',g_totp_key:'groww_totp_api_key',g_secret:'groww_secret',
  a_key:'angel_api_key',a_client:'angel_client_id',a_mpin:'angel_mpin',a_totp:'angel_totp_secret'};
// prefill from this browser's last save (server holds no values back to us)
for (const id in ids){ const v = localStorage.getItem('cfg_'+id); if(v) document.getElementById(id).value = v; }

async function refreshStatus(){
  try{
    const r = await fetch('/api/config/status'); const d = await r.json();
    const box = document.getElementById('status'); box.innerHTML='';
    const labels = {groww_manual_token:'Groww Access Token',groww_api_key:'Groww Key',groww_totp_secret:'Groww TOTP Secret',groww_totp_api_key:'Groww TOTP Key',groww_secret:'Groww Secret',
      angel_api_key:'Angel Key',angel_client_id:'Angel Client',angel_mpin:'Angel MPIN',angel_totp_secret:'Angel TOTP'};
    for (const k in labels){ const p=document.createElement('span'); p.className='pill'+(d[k]?' on':''); p.textContent=labels[k]+(d[k]?' ✓':' —'); box.appendChild(p); }
  }catch(e){ document.getElementById('status').textContent = 'cannot reach server'; }
}
function toast(msg){ const t=document.getElementById('toast'); t.textContent=msg; t.style.display='block'; setTimeout(()=>t.style.display='none',2500); }

async function doSave(){
  const body={};
  for (const id in ids){ body[ids[id]] = document.getElementById(id).value; localStorage.setItem('cfg_'+id, document.getElementById(id).value); }
  const r = await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r.ok) throw new Error('save failed');
  refreshStatus();
}
async function saveAll(){
  try{ await doSave(); toast('Saved ✓'); }
  catch(e){ toast('Save failed — check backend is awake'); }
}

async function testOne(which){
  const box = document.getElementById('r_'+which);
  box.className='res'; box.style.display='block'; box.textContent='Saving + testing…';
  try{
    await doSave();
    const r = await fetch('/api/test/'+which); const d = await r.json();
    box.className = 'res ' + (d.ok ? 'ok' : 'bad');
    box.textContent = d.message;
  }catch(e){ box.className='res bad'; box.textContent='Could not reach backend'; }
}
refreshStatus();
</script>
</body></html>`;

app.get('/setup', (req, res) => res.type('html').send(SETUP_HTML));

// Reports the public IP this server is actually calling out from — paste this
// exact value into Groww/Angel's "static IP" / IP whitelist field.
app.get('/api/myip', async (req, res) => {
  try {
    const r = await axios.get('https://api.ipify.org?format=json', { timeout: 5000 });
    res.json({ ip: r.data.ip });
  } catch (e) { res.status(500).json({ error: 'Could not detect IP: ' + e.message }); }
});

app.get('/api/health', (req, res) => res.json({
  ok: true,
  groww_configured: !!CFG.groww.apiKey,
  angel_configured: !!(CFG.angel.apiKey && CFG.angel.totpSecret),
}));
app.get('/', (req, res) => res.send('NIFTY Option Pro backend running.'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Listening on ' + PORT));
