
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import dotenv from 'dotenv';
import rateLimit from 'express-rate-limit';
import axios from 'axios';
import sqlite3 from 'sqlite3';
import { open } from 'sqlite';
import jwt from 'jsonwebtoken';
import { customAlphabet } from 'nanoid';

dotenv.config();

const app = express();
app.use(helmet());
app.use(express.json());
app.use(morgan('tiny'));

const ORIGIN = process.env.ORIGIN || '*';
app.use(cors({ origin: ORIGIN.split(','), credentials: true }));

const limiter = rateLimit({ windowMs: 60*1000, max: 60 });
app.use(limiter);

let db;
(async () => {
  const dbFile = process.env.DB_FILE || './wheel.db';
  sqlite3.verbose();
  db = await open({ filename: dbFile, driver: sqlite3.Database });
  await db.exec(`
    CREATE TABLE IF NOT EXISTS otps (
      phone TEXT PRIMARY KEY,
      code TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      attempts INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS spins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      phone TEXT NOT NULL,
      spun_on DATE NOT NULL,
      prize TEXT NOT NULL,
      coupon TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS users (
      phone TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL
    );
  `);
})();

const TZ = process.env.TIME_ZONE || 'Asia/Kolkata';
const JWT_SECRET = process.env.JWT_SECRET || 'change-me';
const OTP_TTL_SEC = parseInt(process.env.OTP_TTL_SEC || '300', 10);
const PRIZES = JSON.parse(process.env.PRIZES || JSON.stringify([
  { label: 'Free Topping', probability: 40 },
  { label: 'Free Drink', probability: 20 },
  { label: 'BOGO Pizza', probability: 20 },
  { label: 'Free Pizza Next Order', probability: 15 },
  { label: 'Exclusive Merch', probability: 5 }
]));
const nano = customAlphabet('ABCDEFGHJKLMNPQRSTUVWXYZ23456789', 10);

function now() { return new Date(); }
function todayKeyLocal() {
  const s = now().toLocaleString('en-US', { timeZone: TZ });
  const d = new Date(s);
  return d.toISOString().slice(0,10);
}
function midnightNextLocal() {
  const s = now().toLocaleString('en-US', { timeZone: TZ });
  const d = new Date(s);
  d.setDate(d.getDate()+1);
  d.setHours(0,0,0,0);
  return d.getTime();
}
function pickPrize() {
  const r = Math.random()*100; let acc = 0;
  for (const p of PRIZES) { acc += p.probability; if (r <= acc) return p; }
  return PRIZES[PRIZES.length-1];
}

async function sendOTP(phone, code) {
  if (process.env.DEV_MODE === 'true') {
    console.log('[DEV_MODE] OTP for', phone, '=>', code);
    return { ok: true };
  }
  if (process.env.MSG91_AUTHKEY) {
    try {
      const url = 'https://api.msg91.com/api/v5/otp';
      const res = await axios.post(url, {
        mobile: phone,
        template_id: process.env.MSG91_TEMPLATE_ID,
        otp: code,
        sender: process.env.MSG91_SENDER
      }, { headers: { authkey: process.env.MSG91_AUTHKEY } });
      return { ok: true, data: res.data };
    } catch (e) {
      console.error('MSG91 error', e?.response?.data || e.message);
      return { ok: false, error: 'Failed to send OTP' };
    }
  }
  return { ok: false, error: 'No OTP provider configured. Set DEV_MODE=true for testing.' };
}

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

app.get('/health', (_, res) => res.json({ ok: true }));

app.post('/api/send-otp', async (req, res) => {
  const { phone } = req.body || {};
  if (!phone) return res.status(400).json({ error: 'phone required' });
  const code = Math.floor(100000 + Math.random()*900000).toString();
  const expires = Date.now() + OTP_TTL_SEC*1000;
  await db.run('INSERT INTO otps (phone, code, expires_at, attempts) VALUES (?,?,?,0) ON CONFLICT(phone) DO UPDATE SET code=excluded.code, expires_at=excluded.expires_at, attempts=0', [phone, code, expires]);
  await db.run('INSERT OR IGNORE INTO users (phone, created_at) VALUES (?,?)', [phone, Date.now()]);
  const sent = await sendOTP(phone, code);
  if (!sent.ok) return res.status(500).json({ error: sent.error });
  return res.json({ ok: true, ttl: OTP_TTL_SEC });
});

app.post('/api/verify-otp', async (req, res) => {
  const { phone, code } = req.body || {};
  if (!phone || !code) return res.status(400).json({ error: 'phone and code required' });
  const row = await db.get('SELECT * FROM otps WHERE phone=?', [phone]);
  if (!row) return res.status(400).json({ error: 'OTP not requested' });
  if (Date.now() > row.expires_at) return res.status(400).json({ error: 'OTP expired' });
  if (row.code !== code) {
    await db.run('UPDATE otps SET attempts = attempts + 1 WHERE phone=?', [phone]);
    return res.status(400).json({ error: 'Invalid code' });
  }
  await db.run('DELETE FROM otps WHERE phone=?', [phone]);
  const token = jwt.sign({ phone }, JWT_SECRET, { expiresIn: '2d' });
  return res.json({ ok: true, token });
});

app.get('/api/can-spin', auth, async (req, res) => {
  const phone = req.user.phone;
  const today = todayKeyLocal();
  const row = await db.get('SELECT spun_on FROM spins WHERE phone=? ORDER BY id DESC LIMIT 1', [phone]);
  if (row && row.spun_on === today) {
    return res.json({ canSpin: false, nextAt: midnightNextLocal() });
  }
  return res.json({ canSpin: true });
});

app.post('/api/spin', auth, async (req, res) => {
  const phone = req.user.phone;
  const today = todayKeyLocal();
  const last = await db.get('SELECT spun_on FROM spins WHERE phone=? ORDER BY id DESC LIMIT 1', [phone]);
  if (last && last.spun_on === today) {
    return res.status(429).json({ error: 'Already spun today', nextAt: midnightNextLocal() });
  }
  const prize = pickPrize();
  const coupon = nano();
  const expiresAt = Date.now() + 7*24*3600*1000;
  await db.run('INSERT INTO spins (phone, spun_on, prize, coupon, expires_at, created_at) VALUES (?,?,?,?,?,?)',
    [phone, today, prize.label, coupon, expiresAt, Date.now()]);
  return res.json({ ok: true, prize: prize.label, coupon, expiresAt });
});

app.get('/api/my-coupons', auth, async (req, res) => {
  const phone = req.user.phone;
  const rows = await db.all('SELECT prize, coupon, expires_at, created_at FROM spins WHERE phone=? ORDER BY id DESC', [phone]);
  return res.json({ coupons: rows });
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => console.log('Mozzarella Wheel backend running on', PORT));
