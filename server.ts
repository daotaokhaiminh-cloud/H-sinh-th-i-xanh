import 'dotenv/config';
import crypto from 'crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// One-way SHA-256 hash matching the HTML app's Admin key verifier (or overridden via env)
const ADMIN_HASH_HEX =
  process.env.ADMIN_KEY_HASH ||
  'f43e1e4e21cfb9bad6a2b5ce57a11f825fd06693d637e79da604cf96c7a28736';

// Pinned Google Apps Script URL for read-only partner lookup verification
const PINNED_GS_URL =
  'https://script.google.com/macros/s/AKfycbyXLV3cUQhP3XfPR2YKy2nAWdvmjHYg0cHSOSW936FVe2b-lHLct1zG-sg-Ni6PDrZH8g/exec';

// Session signing key (process.env with ephemeral in-memory randomBytes fallback)
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const DATA_DIR = path.resolve(__dirname, 'data');
const REGS_FILE = path.resolve(DATA_DIR, 'qr-regs.json');
const MEMBERS_FILE = path.resolve(DATA_DIR, 'members-index.json');

fs.mkdirSync(DATA_DIR, { recursive: true });

interface RegRecord {
  id: string;
  ts: number;
  upd: number;
  requestedAt: string;
  recordedAt?: string;
  issuedAt?: string;
  issuedCode?: string;
  sponsorCode: string;
  sponsorName: string;
  sponsorPhone: string;
  status: 'draft' | 'requested' | 'recorded' | 'issued';
  source: 'qr' | 'app';
  gsSynced?: boolean;
  name: string;
  phone: string;
  email: string;
  cccd: string;
  dob: string;
  gender: string;
  joined: string;
  idIssueDate: string;
  idIssuePlace: string;
  address: string;
  bankAccount: string;
  bankName: string;
}

interface MemberIndexItem {
  code: string;
  name: string;
  phone: string;
  cccdHash: string;
}

function safeReadJson<T>(filePath: string, fallback: T): T {
  if (!filePath.startsWith(DATA_DIR + path.sep)) return fallback;
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function safeWriteJson(filePath: string, data: unknown): void {
  if (!filePath.startsWith(DATA_DIR + path.sep)) return;
  const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, filePath);
}

let regsStore: RegRecord[] = safeReadJson<RegRecord[]>(REGS_FILE, []);
let membersIndex: MemberIndexItem[] = safeReadJson<MemberIndexItem[]>(
  MEMBERS_FILE,
  []
);

const sha256Hex = (value: string): string =>
  crypto.createHash('sha256').update(value, 'utf8').digest('hex');

function timingSafeHexEqual(aHex: string, bHex: string): boolean {
  try {
    const a = Buffer.from(aHex, 'hex');
    const b = Buffer.from(bHex, 'hex');
    if (a.length === 0 || a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function verifyAdminKey(candidate: string): boolean {
  if (!candidate || typeof candidate !== 'string') return false;
  return timingSafeHexEqual(sha256Hex(candidate.trim()), ADMIN_HASH_HEX);
}

interface PartnerTokenPayload {
  role: 'partner';
  code: string;
  exp: number;
}

function signPartnerToken(code: string): string {
  const payload: PartnerTokenPayload = {
    role: 'partner',
    code,
    exp: Date.now() + 24 * 60 * 60 * 1000,
  };
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString(
    'base64url'
  );
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  return `pt.${body}.${sig}`;
}

function verifyPartnerToken(token: string): PartnerTokenPayload | null {
  if (!token.startsWith('pt.')) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [, body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf))
    return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(body, 'base64url').toString('utf8')
    ) as PartnerTokenPayload;
    if (
      parsed.role !== 'partner' ||
      typeof parsed.code !== 'string' ||
      parsed.exp < Date.now()
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

type AuthContext =
  | { role: 'admin' }
  | { role: 'partner'; code: string }
  | null;

function extractAuth(req: Request): AuthContext {
  const authHeader = String(req.headers.authorization || '').trim();
  if (!authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  if (verifyAdminKey(token)) return { role: 'admin' };
  const partner = verifyPartnerToken(token);
  if (partner) return { role: 'partner', code: partner.code };
  return null;
}

// Simple per-IP rate limiting for public registration endpoint
const rateHits = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(ip: string, limit = 30, windowMs = 60_000): boolean {
  const now = Date.now();
  const entry = rateHits.get(ip);
  if (!entry || entry.resetAt <= now) {
    rateHits.set(ip, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= limit) return false;
  entry.count += 1;
  return true;
}

const normPhone = (v: unknown): string =>
  String(v ?? '')
    .replace(/\D/g, '')
    .replace(/^84(?=\d{9}$)/, '0');
const cleanText = (v: unknown, max = 160): string =>
  String(v ?? '')
    .trim()
    .slice(0, max);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CODE_RE = /^GTTN-\d{6}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

async function verifyPartnerWithSheet(
  code: string,
  cccd: string
): Promise<MemberIndexItem | null> {
  try {
    const url = new URL(PINNED_GS_URL);
    url.searchParams.set('action', 'me');
    url.searchParams.set('q', code);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    const resp = await fetch(url.toString(), { signal: controller.signal });
    clearTimeout(timer);
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      member?: { code?: string; name?: string; phone?: string; cccd?: string };
      members?: Array<{
        code?: string;
        name?: string;
        phone?: string;
        cccd?: string;
      }>;
    };
    const candidates = [
      ...(data.member ? [data.member] : []),
      ...(Array.isArray(data.members) ? data.members : []),
    ];
    const matched = candidates.find(
      (m) =>
        String(m.code || '').toUpperCase() === code &&
        String(m.cccd || '').replace(/\s/g, '') === cccd
    );
    if (!matched) return null;
    return {
      code,
      name: cleanText(matched.name, 120),
      phone: normPhone(matched.phone),
      cccdHash: sha256Hex(cccd),
    };
  } catch {
    return null;
  }
}

async function lookupSponsorFromSheet(
  code: string
): Promise<{ code: string; name: string } | null> {
  try {
    const url = new URL(PINNED_GS_URL);
    url.searchParams.set('action', 'me');
    url.searchParams.set('q', code);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    const resp = await fetch(url.toString(), { signal: controller.signal });
    clearTimeout(timer);
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      member?: { code?: string; name?: string };
      members?: Array<{ code?: string; name?: string }>;
    };
    const candidates = [
      ...(data.member ? [data.member] : []),
      ...(Array.isArray(data.members) ? data.members : []),
    ];
    const found = candidates.find(
      (m) => String(m.code || '').toUpperCase() === code
    );
    if (!found || !found.name) return null;
    return { code, name: cleanText(found.name, 120) };
  } catch {
    return null;
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '512kb' }));

  // Public runtime config (exposes safe APP_URL only, no secrets)
  app.get('/api/config', (req: Request, res: Response) => {
    const envUrl = (process.env.APP_URL || '').trim().replace(/\/$/, '');
    const proto = req.protocol || 'https';
    const host = req.get('x-forwarded-host') || req.get('host') || '';
    const derivedUrl = host ? `${proto}://${host}` : '';
    res.json({
      appUrl: envUrl && /^https?:\/\//.test(envUrl) ? envUrl : derivedUrl,
    });
  });

  // Public minimal sponsor display name lookup (no PII returned)
  app.get('/api/sponsor/:code', async (req: Request, res: Response) => {
    const code = String(req.params.code || '')
      .trim()
      .toUpperCase();
    if (!CODE_RE.test(code)) {
      res.status(400).json({ ok: false, error: 'Mã người giới thiệu không hợp lệ.' });
      return;
    }
    const local = membersIndex.find((m) => m.code === code);
    if (local) {
      res.json({ ok: true, code: local.code, name: local.name });
      return;
    }
    const remote = await lookupSponsorFromSheet(code);
    if (remote) {
      res.json({ ok: true, code: remote.code, name: remote.name });
      return;
    }
    res.json({ ok: true, code, name: '' });
  });

  // Admin syncs minimal member index (code, name, phone, cccdHash) for offline/fast partner verification
  app.post('/api/members-index', (req: Request, res: Response) => {
    const auth = extractAuth(req);
    if (!auth || auth.role !== 'admin') {
      res.status(401).json({ ok: false, error: 'Unauthorized' });
      return;
    }
    const items = Array.isArray(req.body?.members) ? req.body.members : [];
    const map = new Map(membersIndex.map((m) => [m.code, m]));
    for (const raw of items.slice(0, 5000)) {
      const code = String(raw?.code || '')
        .trim()
        .toUpperCase();
      const cccdHash = String(raw?.cccdHash || '').trim().toLowerCase();
      if (!CODE_RE.test(code) || !/^[a-f0-9]{64}$/.test(cccdHash)) continue;
      map.set(code, {
        code,
        name: cleanText(raw?.name, 120),
        phone: normPhone(raw?.phone),
        cccdHash,
      });
    }
    membersIndex = Array.from(map.values());
    safeWriteJson(MEMBERS_FILE, membersIndex);
    res.json({ ok: true, count: membersIndex.length });
  });

  // Issue a scoped Bearer token for a verified partner (member)
  app.post('/api/partner-session', async (req: Request, res: Response) => {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`ps:${ip}`, 40, 60_000)) {
      res.status(429).json({ ok: false, error: 'Quá nhiều yêu cầu, vui lòng thử lại.' });
      return;
    }
    const code = String(req.body?.code || '')
      .trim()
      .toUpperCase();
    const cccd = String(req.body?.cccd || '').replace(/\s/g, '');
    if (!CODE_RE.test(code) || !/^\d{12}$/.test(cccd)) {
      res.status(400).json({ ok: false, error: 'Thông tin xác thực không hợp lệ.' });
      return;
    }
    const expectedHash = sha256Hex(cccd);
    let found = membersIndex.find(
      (m) => m.code === code && timingSafeHexEqual(m.cccdHash, expectedHash)
    );
    if (!found) {
      const remote = await verifyPartnerWithSheet(code, cccd);
      if (remote) {
        membersIndex = [
          ...membersIndex.filter((m) => m.code !== remote.code),
          remote,
        ];
        safeWriteJson(MEMBERS_FILE, membersIndex);
        found = remote;
      }
    }
    if (!found) {
      res.status(401).json({ ok: false, error: 'Không xác thực được tài khoản thành viên.' });
      return;
    }
    res.json({ ok: true, token: signPartnerToken(found.code) });
  });

  // Public endpoint: submit a QR member-code registration request
  app.post('/api/qr-regs', (req: Request, res: Response) => {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`reg:${ip}`, 20, 60_000)) {
      res
        .status(429)
        .json({ ok: false, error: 'Bạn thao tác quá nhanh, vui lòng thử lại sau 1 phút.' });
      return;
    }
    const body = req.body || {};
    const sponsorCode = String(body.sponsorCode || '')
      .trim()
      .toUpperCase();
    if (!CODE_RE.test(sponsorCode)) {
      res.status(400).json({ ok: false, error: 'Mã người giới thiệu không hợp lệ.' });
      return;
    }

    const name = cleanText(body.name, 120);
    const phone = normPhone(body.phone);
    const email = cleanText(body.email, 120).toLowerCase();
    const cccd = String(body.cccd || '').replace(/\s/g, '');
    const bankAccount = String(body.bankAccount || '').replace(/[\s.\-]/g, '');
    const bankName = cleanText(body.bankName, 100);
    const dob = DATE_RE.test(String(body.dob || '')) ? String(body.dob) : '';
    const joined = DATE_RE.test(String(body.joined || ''))
      ? String(body.joined)
      : new Date().toISOString().slice(0, 10);
    const idIssueDate = DATE_RE.test(String(body.idIssueDate || ''))
      ? String(body.idIssueDate)
      : '';
    const idIssuePlace = cleanText(body.idIssuePlace, 120);
    const address = cleanText(body.address, 250);
    const genderRaw = cleanText(body.gender, 20);
    const gender = ['Nam', 'Nữ', 'Khác'].includes(genderRaw) ? genderRaw : 'Nam';

    if (!name || !phone || !cccd) {
      res.status(400).json({ ok: false, error: 'Vui lòng nhập Họ tên, SĐT và CCCD.' });
      return;
    }
    if (!/^\d{9,11}$/.test(phone)) {
      res
        .status(400)
        .json({ ok: false, error: 'Số điện thoại không hợp lệ (9-11 chữ số).' });
      return;
    }
    if (!/^\d{12}$/.test(cccd)) {
      res.status(400).json({ ok: false, error: 'CCCD cần đủ 12 chữ số.' });
      return;
    }
    if (!EMAIL_RE.test(email)) {
      res
        .status(400)
        .json({ ok: false, error: 'Nhập email hợp lệ để nhận mã OTP.' });
      return;
    }
    if ((bankAccount || bankName) && (!bankAccount || !bankName)) {
      res.status(400).json({
        ok: false,
        error: 'Nhập đủ cả Số tài khoản và Tên ngân hàng (hoặc để trống cả hai).',
      });
      return;
    }
    if (bankAccount && !/^\d{6,20}$/.test(bankAccount)) {
      res.status(400).json({ ok: false, error: 'Số tài khoản chỉ gồm 6-20 chữ số.' });
      return;
    }

    const cccdHash = sha256Hex(cccd);
    if (
      membersIndex.some((m) => m.phone === phone || m.cccdHash === cccdHash)
    ) {
      res.status(409).json({
        ok: false,
        error: 'Số điện thoại hoặc CCCD này đã là thành viên trong hệ thống.',
      });
      return;
    }

    const duplicatePending = regsStore.find(
      (x) =>
        x.status !== 'draft' &&
        x.status !== 'issued' &&
        (x.cccd === cccd || x.phone === phone)
    );
    if (duplicatePending) {
      res.status(409).json({
        ok: false,
        error: 'Đã có một yêu cầu cấp mã đang chờ xử lý với SĐT/CCCD này.',
      });
      return;
    }

    const sponsorObj = membersIndex.find((m) => m.code === sponsorCode);
    const idRaw = cleanText(body.id, 60);
    const id = /^REG-\d{10,}-\d{1,10}$/.test(idRaw)
      ? idRaw
      : `REG-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;

    const now = Date.now();
    const record: RegRecord = {
      id,
      ts: now,
      upd: now,
      requestedAt:
        cleanText(body.requestedAt, 40) || new Date().toLocaleString('vi-VN'),
      sponsorCode,
      sponsorName: sponsorObj?.name || cleanText(body.sponsorName, 120) || sponsorCode,
      sponsorPhone: sponsorObj?.phone || normPhone(body.sponsorPhone),
      status: 'requested',
      source: 'qr',
      gsSynced: false,
      name,
      phone,
      email,
      cccd,
      dob,
      gender,
      joined,
      idIssueDate,
      idIssuePlace,
      address,
      bankAccount,
      bankName,
    };

    const existingIdx = regsStore.findIndex((r) => r.id === record.id);
    if (existingIdx >= 0) {
      regsStore[existingIdx] = record;
    } else {
      regsStore.push(record);
    }
    safeWriteJson(REGS_FILE, regsStore);

    res.status(201).json({ ok: true, reg: record });
  });

  // Authenticated GET: Admin gets all requests; Partner gets only requests they sponsored
  app.get('/api/qr-regs', (req: Request, res: Response) => {
    const auth = extractAuth(req);
    if (!auth) {
      res.status(401).json({ ok: false, error: 'Unauthorized' });
      return;
    }
    if (auth.role === 'admin') {
      res.json({ ok: true, regs: regsStore });
      return;
    }
    const mine = regsStore.filter((r) => r.sponsorCode === auth.code);
    res.json({ ok: true, regs: mine });
  });

  // Admin updates status (recorded / issued / gsSynced)
  app.patch('/api/qr-regs/:id', (req: Request, res: Response) => {
    const auth = extractAuth(req);
    if (!auth || auth.role !== 'admin') {
      res.status(401).json({ ok: false, error: 'Unauthorized' });
      return;
    }
    const id = cleanText(req.params.id, 80);
    const idx = regsStore.findIndex((r) => r.id === id);
    if (idx < 0) {
      res.status(404).json({ ok: false, error: 'Không tìm thấy yêu cầu.' });
      return;
    }
    const cur = regsStore[idx];
    const body = req.body || {};
    const nextStatus = body.status;
    if (
      nextStatus &&
      ['draft', 'requested', 'recorded', 'issued'].includes(nextStatus)
    ) {
      cur.status = nextStatus;
    }
    if (typeof body.recordedAt === 'string') {
      cur.recordedAt = cleanText(body.recordedAt, 40);
    }
    if (typeof body.issuedAt === 'string') {
      cur.issuedAt = cleanText(body.issuedAt, 40);
    }
    if (typeof body.issuedCode === 'string' && CODE_RE.test(body.issuedCode)) {
      cur.issuedCode = body.issuedCode;
    }
    if (typeof body.gsSynced === 'boolean') {
      cur.gsSynced = body.gsSynced;
    }
    cur.upd = Math.max(Date.now(), cur.upd + 1);
    safeWriteJson(REGS_FILE, regsStore);
    res.json({ ok: true, reg: cur });
  });

  // Delete request: Admin can delete any; Partner can delete own non-processed request
  app.delete('/api/qr-regs/:id', (req: Request, res: Response) => {
    const auth = extractAuth(req);
    if (!auth) {
      res.status(401).json({ ok: false, error: 'Unauthorized' });
      return;
    }
    const id = cleanText(req.params.id, 80);
    const existing = regsStore.find((r) => r.id === id);
    if (!existing) {
      res.json({ ok: true });
      return;
    }
    if (auth.role === 'partner') {
      if (
        existing.sponsorCode !== auth.code ||
        existing.status === 'recorded' ||
        existing.status === 'issued'
      ) {
        res.status(403).json({ ok: false, error: 'Không có quyền xóa yêu cầu này.' });
        return;
      }
    }
    regsStore = regsStore.filter((r) => r.id !== id);
    safeWriteJson(REGS_FILE, regsStore);
    res.json({ ok: true });
  });

  if (!IS_PROD) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response, next: NextFunction) => {
      const indexFile = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        next();
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
