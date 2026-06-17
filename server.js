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
    apiKey: eyJraWQiOiJaTUtjVXciLCJhbGciOiJFUzI1NiJ9.eyJleHAiOjI1NzAxMjIzNDQsImlhdCI6MTc4MTcyMjM0NCwibmJmIjoxNzgxNzIyMzQ0LCJzdWIiOiJ7XCJ0b2tlblJlZklkXCI6XCIzZDdmMjA4NS1mZTMyLTRhODctOTJlYS0xNzJmMzJkMTZjMGJcIixcInZlbmRvckludGVncmF0aW9uS2V5XCI6XCJlMzFmZjIzYjA4NmI0MDZjODg3NGIyZjZkODQ5NTMxM1wiLFwidXNlckFjY291bnRJZFwiOlwiYWVjNGFmMGQtMDdlZC00YzI3LTg2ZTgtZmVhMzYzZmJkOWE2XCIsXCJkZXZpY2VJZFwiOlwiMmRlMzc5MDctMzA3YS01Y2FjLTkyOWUtM2UwNzY0ZTFlOGViXCIsXCJzZXNzaW9uSWRcIjpcImY2NzgwMmZmLWZkNmItNDg3Ni05NDQ4LTM1NTI1MTFhYTUwM1wiLFwiYWRkaXRpb25hbERhdGFcIjpcIno1NC9NZzltdjE2WXdmb0gvS0EwYkcyWDBZcHNXZmNscHk5d0NDQk54TkZSTkczdTlLa2pWZDNoWjU1ZStNZERhWXBOVi9UOUxIRmtQejFFQisybTdRPT1cIixcInJvbGVcIjpcImF1dGgtdG90cFwiLFwic291cmNlSXBBZGRyZXNzXCI6XCIyNDA5OjQwYzE6MTEwZjo4NGRlOjM0NTE6ZmZkMToxZDVmOjRjZGMsMTYyLjE1OC4yMzUuMjA2LDM1LjI0MS4yMy4xMjNcIixcInR3b0ZhRXhwaXJ5VHNcIjoyNTcwMTIyMzQ0NDY4LFwidmVuZG9yTmFtZVwiOlwiZ3Jvd3dBcGlcIn0iLCJpc3MiOiJhcGV4LWF1dGgtcHJvZC1hcHAifQ.axhEOErYyPDCd0LSh14SWKBKpjeno-Dr0_gP2uoEjo13RT-SLib5DmUxM_fsF7vSJpjz_CUbRE_KAMqKznSs0g|| '',
    totpSecret: FPUCDL4ENICSCIRPTUZLTHHUNMFJYZES || '',
    secret: Gw$8NFRF0El!3HB*GHFEq%XPyLLQ#gdJ || '',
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

function genTOTP(secret) {
  return speakeasy.totp({ secret, encoding: 'base32' });
}

// ─────────────────────────────────────────────────────────────────────────
// GROWW AUTH
// ─────────────────────────────────────────────────────────────────────────
async function growwLogin() {
  if (sess.groww.token && Date.now() < sess.groww.exp) return sess.groww.token;
  if (!CFG.groww.apiKey) throw new Error('GROWW_API_KEY not set on server');

  let body;
  if (CFG.groww.totpSecret) {
    body = { key_type: 'totp', totp: genTOTP(CFG.groww.totpSecret) };
  } else if (CFG.groww.secret) {
    const ts = Math.floor(Date.now() / 1000).toString();
    const checksum = crypto.createHash('sha256').update(CFG.groww.secret + ts).digest('hex');
    body = { key_type: 'approval', checksum, timestamp: ts };
  } else {
    throw new Error('Set GROWW_TOTP_SECRET or GROWW_SECRET on server');
  }

  const r = await axios.post(`${GROWW_BASE}/token/api/access`, body, {
    headers: { Authorization: `Bearer ${CFG.groww.apiKey}`, 'Content-Type': 'application/json' },
    validateStatus: () => true,
  });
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
    sess.groww.token = null;
    const t2 = await growwLogin();
    const r2 = await axios.get(`${GROWW_BASE}${path}`, { params, headers: growwHeaders(t2), validateStatus: () => true });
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
  const totp = genTOTP(CFG.angel.totpSecret);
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
app.get('/api/health', (req, res) => res.json({
  ok: true,
  groww_configured: !!CFG.groww.apiKey,
  angel_configured: !!(CFG.angel.apiKey && CFG.angel.totpSecret),
}));
app.get('/', (req, res) => res.send('NIFTY Option Pro backend running.'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Listening on ' + PORT));
