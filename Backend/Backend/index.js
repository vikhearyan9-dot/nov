import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import mongoose from 'mongoose';
import { connectDB } from './config/db.js';
import {
  hashPassword,
  verifyPassword,
  encryptCredential,
  decryptCredential,
} from './utils/crypto.js';
import { User } from './models/User.js';
import { FeePayment } from './models/FeePayment.js';
import { Attendance } from './models/Attendance.js';
import { HolidayRequest } from './models/HolidayRequest.js';
import { Message } from './models/Message.js';
import { StudySession } from './models/StudySession.js';
import { SaturdayTestMark } from './models/SaturdayTestMark.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.set('trust proxy', 1);
app.set('etag', false);
app.use(express.json({ limit: '1mb' }));
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

// Configure CORS for cross-origin frontend deployments (e.g. Vercel -> Render)
const configuredOrigins = [
  ...(process.env.CORS_ORIGIN || '').split(','),
  ...(process.env.FRONTEND_URL || '').split(','),
]
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const isProd = process.env.NODE_ENV === 'production';

function isLocalhostOrigin(origin) {
  try {
    const { hostname } = new URL(origin);
    return hostname === 'localhost' || hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

const corsOptions = {
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    const normalized = origin.replace(/\/+$/, '');
    if (
      configuredOrigins.includes(normalized) ||
      (!isProd && (configuredOrigins.length === 0 || isLocalhostOrigin(normalized))) ||
      (configuredOrigins.includes('*') && !isProd)
    ) {
      return callback(null, true);
    }
    return callback(null, false);
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Cache-Control', 'Pragma', 'Expires'],
  credentials: true,
};

app.use(cors(corsOptions));
app.options('/{*splat}', cors(corsOptions));

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// Ensure MongoDB connection and disable HTTP caching on all API responses
app.use('/api', async (_req, res, next) => {
  res.set({
    'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
    Pragma: 'no-cache',
    Expires: '0',
    'Surrogate-Control': 'no-store',
  });
  try {
    await connectDB();
    next();
  } catch (err) {
    res.status(500).json({
      error: isProd ? 'Database connection error.' : err.message || 'Database connection error.',
    });
  }
});

app.get(
  '/api/health',
  asyncHandler(async (_req, res) => {
    const userCount = await User.countDocuments();
    res.json({
      ok: true,
      runtime: 'mongodb-mongoose',
      connected: mongoose.connection.readyState === 1,
      database: mongoose.connection?.name || null,
      users: userCount,
    });
  })
);

const PORT = Number(process.env.PORT) || 5000;

function getTokenSecret() {
  const secret = process.env.JWT_SECRET || process.env.SR_TOKEN_SECRET;
  if (secret) return secret;
  if (process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET environment variable must be set in production.');
  }
  return 'sr-class-dev-session-hmac-secret';
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', getTokenSecret()).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expected = crypto.createHmac('sha256', getTokenSecret()).update(data).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      cookies[k] = v;
    }
  }
  return cookies;
}

async function getAuthUser(req) {
  const cookies = parseCookies(req);
  const authHeader = req.headers.authorization;
  const token =
    (authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null) ||
    cookies.sr_token;
  const payload = verifyToken(token);
  if (!payload || !mongoose.isValidObjectId(payload.id)) return null;
  const user = await User.findById(payload.id)
    .select('_id user_id role name class_level monthly_fee fee_reminder_day')
    .lean();
  return user || null;
}

async function requireAuth(req, res, next) {
  try {
    const user = await getAuthUser(req);
    if (!user) return res.status(401).json({ error: 'Authentication required' });
    req.user = user;
    next();
  } catch (err) {
    next(err);
  }
}

function requireRole(role) {
  return async (req, res, next) => {
    try {
      const user = await getAuthUser(req);
      if (!user) return res.status(401).json({ error: 'Authentication required' });
      if (user.role !== role) return res.status(403).json({ error: 'Access denied' });
      req.user = user;
      next();
    } catch (err) {
      next(err);
    }
  };
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isValidYMD(value) {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value);
}

function isValidMonthKey(value) {
  return typeof value === 'string' && /^\d{4}-\d{2}$/.test(value);
}

function parseClassLevel(value) {
  if (value === undefined || value === null || value === '') return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 12 ? n : null;
}

function formatLocalYMD(d) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(
    d.getDate()
  ).padStart(2, '0')}`;
}

function getTodayStr() {
  return formatLocalYMD(new Date());
}

function getMonthKey(date = new Date()) {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}`;
}

/**
 * Returns the most recent Friday (YYYY-MM-DD) on or before `refDate`.
 */
function getLastFridayStr(refDate = new Date()) {
  const d = new Date(refDate.getFullYear(), refDate.getMonth(), refDate.getDate());
  const diff = (d.getDay() - 5 + 7) % 7;
  d.setDate(d.getDate() - diff);
  return formatLocalYMD(d);
}

/**
 * Default Saturday test date for the current weekly cycle.
 */
function getDefaultSaturdayDateStr(refDate = new Date()) {
  const d = new Date(refDate.getFullYear(), refDate.getMonth(), refDate.getDate());
  const dow = d.getDay();
  if (dow === 5) {
    d.setDate(d.getDate() + 1);
  } else if (dow !== 6) {
    const diff = (dow - 6 + 7) % 7;
    d.setDate(d.getDate() - diff);
  }
  return formatLocalYMD(d);
}

function serializeUser(u) {
  return {
    id: String(u._id),
    userId: u.user_id,
    role: u.role,
    name: u.name,
    classLevel: u.class_level,
    monthlyFee: u.monthly_fee,
    feeReminderDay: u.fee_reminder_day,
  };
}

// ==================== AUTH ROUTES ====================
app.post(
  '/api/auth/login',
  asyncHandler(async (req, res) => {
    const { userId, password } = req.body || {};
    const cleanId = String(userId || '').trim();
    const rawPass = String(password || '');
    const trimmedPass = rawPass.trim();
    if (!cleanId || !rawPass) {
      return res.status(400).json({ error: 'User ID / Username and Password are required.' });
    }

    // Match exact User ID first (case-insensitive), then fallback to Full Name / Username
    const byId = await User.find({ user_id_lower: cleanId.toLowerCase() }).lean();
    const byName = await User.find({
      name: { $regex: `^${escapeRegex(cleanId)}$`, $options: 'i' },
    }).lean();
    const seenIds = new Set(byId.map((u) => String(u._id)));
    const candidates = [...byId, ...byName.filter((u) => !seenIds.has(String(u._id)))];

    const user = candidates.find(
      (candidate) =>
        verifyPassword(rawPass, candidate.password_hash) ||
        (trimmedPass && trimmedPass !== rawPass && verifyPassword(trimmedPass, candidate.password_hash))
    );

    if (!user) {
      return res.status(401).json({ error: 'Invalid User ID / Username or Password.' });
    }

    const token = signToken({
      id: String(user._id),
      role: user.role,
      exp: Date.now() + 1000 * 60 * 60 * 24 * 7,
    });

    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
    const isCrossOrigin = Boolean(req.headers.origin && !isLocalhostOrigin(req.headers.origin));
    const cookieAttrs =
      isCrossOrigin && isHttps
        ? 'HttpOnly; Path=/; SameSite=None; Secure'
        : `HttpOnly; Path=/; SameSite=Lax${isHttps ? '; Secure' : ''}`;

    res.setHeader(
      'Set-Cookie',
      `sr_token=${encodeURIComponent(token)}; ${cookieAttrs}; Max-Age=${60 * 60 * 24 * 7}`
    );
    res.json({ user: serializeUser(user), token });
  })
);

app.post('/api/auth/logout', (req, res) => {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const isCrossOrigin = Boolean(req.headers.origin && !isLocalhostOrigin(req.headers.origin));
  const cookieAttrs =
    isCrossOrigin && isHttps
      ? 'HttpOnly; Path=/; SameSite=None; Secure'
      : `HttpOnly; Path=/; SameSite=Lax${isHttps ? '; Secure' : ''}`;
  res.setHeader('Set-Cookie', `sr_token=; ${cookieAttrs}; Max-Age=0`);
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: serializeUser(req.user) });
});

app.post(
  '/api/teacher/change-password',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    const rawCurrent = String(currentPassword || '');
    const trimmedCurrent = rawCurrent.trim();
    const cleanNew = String(newPassword || '').trim();

    if (!rawCurrent || !cleanNew) {
      return res.status(400).json({ error: 'Current password and new password are required.' });
    }
    if (cleanNew.length < 3) {
      return res.status(400).json({ error: 'New password must be at least 3 characters long.' });
    }

    const teacher = await User.findOne({ _id: req.user._id, role: 'teacher' });
    if (!teacher) {
      return res.status(404).json({ error: 'Teacher account not found.' });
    }

    const currentValid =
      verifyPassword(rawCurrent, teacher.password_hash) ||
      (trimmedCurrent &&
        trimmedCurrent !== rawCurrent &&
        verifyPassword(trimmedCurrent, teacher.password_hash));
    if (!currentValid) {
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }

    teacher.password_hash = hashPassword(cleanNew);
    teacher.password_enc = encryptCredential(cleanNew);
    await teacher.save();

    res.json({ ok: true });
  })
);

// ==================== TEACHER ADMIN ROUTES ====================
app.get(
  '/api/teacher/students',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const classLevel = parseClassLevel(req.query.classLevel);
    const search = req.query.search ? String(req.query.search).trim() : '';
    const date = req.query.date ? String(req.query.date).trim() : getTodayStr();
    const monthKey = req.query.month ? String(req.query.month).trim() : getMonthKey();
    if (!isValidYMD(date)) {
      return res.status(400).json({ error: 'Invalid date format (expected YYYY-MM-DD).' });
    }
    if (!isValidMonthKey(monthKey)) {
      return res.status(400).json({ error: 'Invalid month format (expected YYYY-MM).' });
    }

    const filter = { role: 'student' };
    if (classLevel) {
      filter.class_level = classLevel;
    }
    if (search) {
      const safe = escapeRegex(search);
      filter.$or = [
        { name: { $regex: safe, $options: 'i' } },
        { user_id: { $regex: safe, $options: 'i' } },
      ];
    }

    const rows = await User.find(filter).sort({ class_level: 1, name: 1 }).lean();
    const studentIds = rows.map((r) => r._id);

    const [attRows, feeRows] = await Promise.all([
      Attendance.find({ student_id: { $in: studentIds }, date }).lean(),
      FeePayment.find({ student_id: { $in: studentIds }, month_key: monthKey }).lean(),
    ]);

    const attMap = new Map(attRows.map((a) => [String(a.student_id), a]));
    const feeMap = new Map(feeRows.map((f) => [String(f.student_id), f]));

    const students = rows.map((r) => {
      const sid = String(r._id);
      const att = attMap.get(sid);
      const fee = feeMap.get(sid);
      return {
        id: sid,
        userId: r.user_id,
        assignedPassword: decryptCredential(r.password_enc),
        name: r.name,
        classLevel: r.class_level,
        monthlyFee: r.monthly_fee,
        feeReminderDay: r.fee_reminder_day,
        attendanceStatus: att?.status || 'unmarked',
        feeStatus: fee?.status || 'unpaid',
        feePaidAt: fee?.paid_at || null,
        createdAt: r.created_at,
      };
    });

    res.json({ students, date, monthKey });
  })
);

app.post(
  '/api/teacher/students',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const { name, userId, password, classLevel, monthlyFee, feeReminderDay } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanUserId = String(userId || '').trim();
    const cleanPass = String(password || '').trim();
    const cls = Number(classLevel);
    const fee = Number(monthlyFee ?? 0);
    const remDay = Number(feeReminderDay ?? 23);

    if (!cleanName || !cleanUserId || !cleanPass) {
      return res.status(400).json({ error: 'Name, User ID, and Password are required.' });
    }
    if (!Number.isInteger(cls) || cls < 1 || cls > 12) {
      return res.status(400).json({ error: 'Class must be between 1 and 12.' });
    }
    if (Number.isNaN(fee) || fee < 0) {
      return res.status(400).json({ error: 'Monthly fee must be a valid non-negative number.' });
    }
    if (!Number.isInteger(remDay) || remDay < 1 || remDay > 31) {
      return res.status(400).json({ error: 'Fee reminder date must be between 1 and 31.' });
    }

    const existing = await User.exists({ user_id_lower: cleanUserId.toLowerCase() });
    if (existing) {
      return res.status(409).json({ error: `User ID "${cleanUserId}" is already in use.` });
    }

    const student = await User.create({
      user_id: cleanUserId,
      user_id_lower: cleanUserId.toLowerCase(),
      password_hash: hashPassword(cleanPass),
      password_enc: encryptCredential(cleanPass),
      role: 'student',
      name: cleanName,
      class_level: cls,
      monthly_fee: fee,
      fee_reminder_day: remDay,
    });

    const currentMonth = getMonthKey();
    await FeePayment.updateOne(
      { student_id: student._id, month_key: currentMonth },
      { $setOnInsert: { student_id: student._id, month_key: currentMonth, amount: fee, status: 'unpaid' } },
      { upsert: true }
    );

    res.status(201).json({
      student: {
        id: String(student._id),
        userId: cleanUserId,
        assignedPassword: cleanPass,
        name: cleanName,
        classLevel: cls,
        monthlyFee: fee,
        feeReminderDay: remDay,
      },
    });
  })
);

app.put(
  '/api/teacher/students/:id',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(404).json({ error: 'Student not found.' });
    }
    const existing = await User.findOne({ _id: id, role: 'student' });
    if (!existing) return res.status(404).json({ error: 'Student not found.' });

    const { name, userId, password, classLevel, monthlyFee, feeReminderDay } = req.body || {};
    const nextName = name !== undefined ? String(name).trim() : existing.name;
    const nextUserId = userId !== undefined ? String(userId).trim() : existing.user_id;
    const nextCls = classLevel !== undefined ? Number(classLevel) : existing.class_level;
    const nextFee = monthlyFee !== undefined ? Number(monthlyFee) : existing.monthly_fee;
    const nextRemDay =
      feeReminderDay !== undefined ? Number(feeReminderDay) : existing.fee_reminder_day;

    if (!nextName || !nextUserId) {
      return res.status(400).json({ error: 'Name and User ID cannot be empty.' });
    }
    if (!Number.isInteger(nextCls) || nextCls < 1 || nextCls > 12) {
      return res.status(400).json({ error: 'Class must be between 1 and 12.' });
    }
    if (Number.isNaN(nextFee) || nextFee < 0) {
      return res.status(400).json({ error: 'Monthly fee must be a valid non-negative number.' });
    }
    if (!Number.isInteger(nextRemDay) || nextRemDay < 1 || nextRemDay > 31) {
      return res.status(400).json({ error: 'Fee reminder date must be between 1 and 31.' });
    }

    const clash = await User.exists({
      user_id_lower: nextUserId.toLowerCase(),
      _id: { $ne: existing._id },
    });
    if (clash) {
      return res.status(409).json({ error: `User ID "${nextUserId}" is already in use.` });
    }

    existing.user_id = nextUserId;
    existing.user_id_lower = nextUserId.toLowerCase();
    existing.name = nextName;
    existing.class_level = nextCls;
    existing.monthly_fee = nextFee;
    existing.fee_reminder_day = nextRemDay;

    if (password && String(password).trim()) {
      const cleanPass = String(password).trim();
      existing.password_hash = hashPassword(cleanPass);
      existing.password_enc = encryptCredential(cleanPass);
    }

    await existing.save();

    const currentMonth = getMonthKey();
    await FeePayment.updateOne(
      { student_id: existing._id, month_key: currentMonth, status: 'unpaid' },
      { $set: { amount: nextFee } }
    );

    res.json({ ok: true });
  })
);

app.delete(
  '/api/teacher/students/:id',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(404).json({ error: 'Student not found.' });
    }
    const deleted = await User.findOneAndDelete({ _id: id, role: 'student' });
    if (!deleted) return res.status(404).json({ error: 'Student not found.' });

    await Promise.all([
      FeePayment.deleteMany({ student_id: id }),
      Attendance.deleteMany({ student_id: id }),
      HolidayRequest.deleteMany({ student_id: id }),
      Message.deleteMany({ target_student_id: id }),
      StudySession.deleteMany({ student_id: id }),
      SaturdayTestMark.deleteMany({ student_id: id }),
    ]);

    res.json({ ok: true });
  })
);

app.post(
  '/api/teacher/attendance',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const { studentId, classLevel, date, status } = req.body || {};
    const targetDate = date ? String(date).trim() : getTodayStr();
    if (!isValidYMD(targetDate)) {
      return res.status(400).json({ error: 'Invalid date format (expected YYYY-MM-DD).' });
    }
    if (!['present', 'absent', 'holiday'].includes(status)) {
      return res.status(400).json({ error: 'Invalid attendance status.' });
    }

    if (studentId) {
      if (!mongoose.isValidObjectId(studentId)) {
        return res.status(404).json({ error: 'Student not found.' });
      }
      const studentExists = await User.exists({ _id: studentId, role: 'student' });
      if (!studentExists) {
        return res.status(404).json({ error: 'Student not found.' });
      }
      await Attendance.findOneAndUpdate(
        { student_id: studentId, date: targetDate },
        { $set: { status, marked_by: req.user._id } },
        { upsert: true }
      );
    } else {
      const parsedClass = parseClassLevel(classLevel);
      const filter = { role: 'student' };
      if (parsedClass) {
        filter.class_level = parsedClass;
      }
      const students = await User.find(filter).select('_id').lean();
      if (students.length > 0) {
        await Attendance.bulkWrite(
          students.map((s) => ({
            updateOne: {
              filter: { student_id: s._id, date: targetDate },
              update: { $set: { status, marked_by: req.user._id } },
              upsert: true,
            },
          }))
        );
      }
    }

    res.json({ ok: true, date: targetDate, status });
  })
);

app.post(
  '/api/teacher/attendance/mark-remaining-present',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const { classLevel, date } = req.body || {};
    const targetDate = date ? String(date).trim() : getTodayStr();
    if (!isValidYMD(targetDate)) {
      return res.status(400).json({ error: 'Invalid date format (expected YYYY-MM-DD).' });
    }

    const parsedClass = parseClassLevel(classLevel);
    const filter = { role: 'student' };
    if (parsedClass) {
      filter.class_level = parsedClass;
    }
    const students = await User.find(filter).select('_id').lean();

    if (students.length > 0) {
      await Attendance.bulkWrite(
        students.map((s) => ({
          updateOne: {
            filter: { student_id: s._id, date: targetDate },
            update: {
              $setOnInsert: {
                student_id: s._id,
                date: targetDate,
                status: 'present',
                marked_by: req.user._id,
              },
            },
            upsert: true,
          },
        }))
      );
    }

    res.json({ ok: true, date: targetDate });
  })
);

app.get(
  '/api/teacher/fees',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const monthKey = req.query.month ? String(req.query.month).trim() : getMonthKey();
    const classLevel = parseClassLevel(req.query.classLevel);
    if (!isValidMonthKey(monthKey)) {
      return res.status(400).json({ error: 'Invalid month format (expected YYYY-MM).' });
    }

    const filter = { role: 'student' };
    if (classLevel) {
      filter.class_level = classLevel;
    }

    const rows = await User.find(filter).sort({ class_level: 1, name: 1 }).lean();
    const studentIds = rows.map((r) => r._id);
    const feeRows = await FeePayment.find({
      student_id: { $in: studentIds },
      month_key: monthKey,
    }).lean();
    const feeMap = new Map(feeRows.map((f) => [String(f.student_id), f]));

    const paid = [];
    const unpaid = [];
    let totalCollected = 0;
    let totalPending = 0;

    for (const r of rows) {
      const fp = feeMap.get(String(r._id));
      const feeStatus = fp?.status || 'unpaid';
      const feeAmount = fp?.amount ?? r.monthly_fee;
      const item = {
        id: String(r._id),
        userId: r.user_id,
        name: r.name,
        classLevel: r.class_level,
        amount: feeAmount,
        feeReminderDay: r.fee_reminder_day,
        status: feeStatus,
        paidAt: fp?.paid_at || null,
      };
      if (feeStatus === 'paid') {
        paid.push(item);
        totalCollected += Number(feeAmount || 0);
      } else {
        unpaid.push(item);
        totalPending += Number(feeAmount || 0);
      }
    }

    res.json({
      monthKey,
      paid,
      unpaid,
      summary: {
        totalExpected: totalCollected + totalPending,
        totalCollected,
        totalPending,
        paidCount: paid.length,
        unpaidCount: unpaid.length,
        totalStudents: rows.length,
      },
    });
  })
);

app.post(
  '/api/teacher/fees/toggle',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const { studentId, monthKey, status } = req.body || {};
    const mKey = monthKey ? String(monthKey).trim() : getMonthKey();
    if (!isValidMonthKey(mKey)) {
      return res.status(400).json({ error: 'Invalid month format (expected YYYY-MM).' });
    }
    if (!studentId || !['paid', 'unpaid'].includes(status)) {
      return res.status(400).json({ error: 'studentId and valid status (paid/unpaid) required.' });
    }
    if (!mongoose.isValidObjectId(studentId)) {
      return res.status(404).json({ error: 'Student not found.' });
    }

    const student = await User.findOne({ _id: studentId, role: 'student' })
      .select('_id monthly_fee')
      .lean();
    if (!student) return res.status(404).json({ error: 'Student not found.' });

    const paidAt = status === 'paid' ? new Date().toISOString() : null;
    await FeePayment.findOneAndUpdate(
      { student_id: student._id, month_key: mKey },
      { $set: { amount: student.monthly_fee, status, paid_at: paidAt } },
      { upsert: true }
    );

    res.json({ ok: true, status, paidAt });
  })
);

app.get(
  '/api/teacher/holidays',
  requireRole('teacher'),
  asyncHandler(async (_req, res) => {
    const rows = await HolidayRequest.find()
      .populate('student_id', 'name user_id class_level')
      .sort({ created_at: -1 })
      .lean();

    rows.sort((a, b) => {
      const aPending = a.status === 'pending' ? 0 : 1;
      const bPending = b.status === 'pending' ? 0 : 1;
      if (aPending !== bPending) return aPending - bPending;
      return new Date(b.created_at) - new Date(a.created_at);
    });

    res.json({
      requests: rows
        .filter((r) => r.student_id)
        .map((r) => ({
          id: String(r._id),
          studentId: String(r.student_id._id),
          studentName: r.student_id.name,
          studentUserId: r.student_id.user_id,
          classLevel: r.student_id.class_level,
          holidayDate: r.holiday_date,
          reason: r.reason,
          status: r.status,
          teacherNote: r.teacher_note,
          createdAt: r.created_at,
          decidedAt: r.decided_at,
        })),
    });
  })
);

app.post(
  '/api/teacher/holidays/:id/decide',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    const { decision, teacherNote } = req.body || {};
    if (!['approved', 'denied'].includes(decision)) {
      return res.status(400).json({ error: 'Decision must be approved or denied.' });
    }
    if (!mongoose.isValidObjectId(id)) {
      return res.status(404).json({ error: 'Holiday request not found.' });
    }

    const decidedAt = new Date().toISOString();
    const updated = await HolidayRequest.findByIdAndUpdate(
      id,
      {
        $set: {
          status: decision,
          teacher_note: String(teacherNote || '').trim(),
          decided_at: decidedAt,
        },
      },
      { new: true }
    );
    if (!updated) return res.status(404).json({ error: 'Holiday request not found.' });

    res.json({ ok: true, decision, decidedAt });
  })
);

app.get(
  '/api/teacher/messages',
  requireRole('teacher'),
  asyncHandler(async (_req, res) => {
    const rows = await Message.find()
      .populate('target_student_id', 'name user_id')
      .sort({ created_at: -1 })
      .lean();

    res.json({
      messages: rows.map((m) => ({
        id: String(m._id),
        targetType: m.target_type,
        targetClass: m.target_class,
        targetStudentId: m.target_student_id ? String(m.target_student_id._id) : null,
        targetStudentName: m.target_student_id?.name || null,
        targetStudentUserId: m.target_student_id?.user_id || null,
        title: m.title,
        body: m.body,
        createdAt: m.created_at,
      })),
    });
  })
);

app.post(
  '/api/teacher/messages',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const { targetType, targetClass, targetStudentId, title, body } = req.body || {};
    if (!['all', 'class', 'student'].includes(targetType)) {
      return res.status(400).json({ error: 'Invalid target type.' });
    }
    const cleanTitle = String(title || '').trim();
    const cleanBody = String(body || '').trim();
    if (!cleanTitle || !cleanBody) {
      return res.status(400).json({ error: 'Title and message body are required.' });
    }

    let cls = null;
    let stuId = null;
    if (targetType === 'class') {
      cls = Number(targetClass);
      if (!Number.isInteger(cls) || cls < 1 || cls > 12) {
        return res.status(400).json({ error: 'Please select a valid class (1–12).' });
      }
    } else if (targetType === 'student') {
      if (!mongoose.isValidObjectId(targetStudentId)) {
        return res.status(404).json({ error: 'Target student not found.' });
      }
      const exists = await User.exists({ _id: targetStudentId, role: 'student' });
      if (!exists) return res.status(404).json({ error: 'Target student not found.' });
      stuId = targetStudentId;
    }

    const msg = await Message.create({
      sender_id: req.user._id,
      target_type: targetType,
      target_class: cls,
      target_student_id: stuId,
      title: cleanTitle,
      body: cleanBody,
    });

    res.status(201).json({ id: String(msg._id) });
  })
);

app.delete(
  '/api/teacher/messages/:id',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(404).json({ error: 'Message not found.' });
    }
    const deleted = await Message.findByIdAndDelete(id);
    if (!deleted) return res.status(404).json({ error: 'Message not found.' });
    res.json({ ok: true });
  })
);

// ==================== SATURDAY TEST MARKS (TEACHER) ====================
app.get(
  '/api/teacher/test-marks',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const now = new Date();
    const lastFridayDate = getLastFridayStr(now);
    const defaultSaturdayDate = getDefaultSaturdayDateStr(now);
    const testDate = req.query.testDate ? String(req.query.testDate).trim() : defaultSaturdayDate;
    const classLevel = parseClassLevel(req.query.classLevel);
    const search = req.query.search ? String(req.query.search).trim() : '';
    if (!isValidYMD(testDate)) {
      return res.status(400).json({ error: 'Invalid testDate format (expected YYYY-MM-DD).' });
    }

    const studentFilter = { role: 'student' };
    if (classLevel) {
      studentFilter.class_level = classLevel;
    }
    if (search) {
      const safe = escapeRegex(search);
      studentFilter.$or = [
        { name: { $regex: safe, $options: 'i' } },
        { user_id: { $regex: safe, $options: 'i' } },
      ];
    }

    const [students, rawActiveMarks, selectedDateMarks] = await Promise.all([
      User.find(studentFilter).select('_id user_id name class_level').sort({ class_level: 1, name: 1 }).lean(),
      SaturdayTestMark.find({ test_date: { $gte: lastFridayDate } })
        .populate('student_id', 'name user_id class_level')
        .lean(),
      SaturdayTestMark.find({ test_date: testDate }).lean(),
    ]);

    const filteredActiveMarks = rawActiveMarks
      .filter((m) => {
        if (!m.student_id) return false;
        if (classLevel && classLevel >= 1 && classLevel <= 12) {
          return m.student_id.class_level === classLevel;
        }
        return true;
      })
      .sort((a, b) => {
        if (a.test_date !== b.test_date) return b.test_date.localeCompare(a.test_date);
        if (a.student_id.class_level !== b.student_id.class_level) {
          return a.student_id.class_level - b.student_id.class_level;
        }
        return a.student_id.name.localeCompare(b.student_id.name);
      });

    const byStudentId = new Map(selectedDateMarks.map((m) => [String(m.student_id), m]));

    res.json({
      testDate,
      defaultSaturdayDate,
      lastFridayDate,
      isFriday: now.getDay() === 5,
      students: students.map((s) => {
        const m = byStudentId.get(String(s._id));
        return {
          id: String(s._id),
          userId: s.user_id,
          name: s.name,
          classLevel: s.class_level,
          mark: m
            ? {
                id: String(m._id),
                testDate: m.test_date,
                subject: m.subject,
                marksObtained: m.marks_obtained,
                maxMarks: m.max_marks,
                remarks: m.remarks,
              }
            : null,
        };
      }),
      activeMarks: filteredActiveMarks.map((m) => ({
        id: String(m._id),
        studentId: String(m.student_id._id),
        studentName: m.student_id.name,
        studentUserId: m.student_id.user_id,
        classLevel: m.student_id.class_level,
        testDate: m.test_date,
        subject: m.subject,
        marksObtained: m.marks_obtained,
        maxMarks: m.max_marks,
        remarks: m.remarks,
      })),
    });
  })
);

app.post(
  '/api/teacher/test-marks',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const { studentId, testDate, subject, marksObtained, maxMarks, remarks, entries } = req.body || {};
    const cleanDate = String(testDate || getDefaultSaturdayDateStr()).trim();
    const cleanSubject = String(subject || 'Saturday Weekly Test').trim();
    const total = Number(maxMarks ?? 100);

    if (!isValidYMD(cleanDate)) {
      return res.status(400).json({ error: 'Invalid testDate format (expected YYYY-MM-DD).' });
    }
    if (!cleanSubject) {
      return res.status(400).json({ error: 'Subject cannot be empty.' });
    }
    if (!Number.isFinite(total) || total <= 0) {
      return res.status(400).json({ error: 'Max marks must be greater than 0.' });
    }

    if (Array.isArray(entries)) {
      const candidateIds = entries
        .filter((item) => mongoose.isValidObjectId(item?.studentId))
        .map((item) => item.studentId);
      const validStudents = await User.find({
        _id: { $in: candidateIds },
        role: 'student',
      })
        .select('_id')
        .lean();
      const validIdSet = new Set(validStudents.map((s) => String(s._id)));

      const ops = [];
      for (const item of entries) {
        if (
          !item ||
          !validIdSet.has(String(item.studentId)) ||
          item.marksObtained === '' ||
          item.marksObtained === null ||
          item.marksObtained === undefined
        ) {
          continue;
        }
        const val = Number(item.marksObtained);
        if (!Number.isFinite(val) || val < 0) continue;
        ops.push({
          updateOne: {
            filter: { student_id: item.studentId, test_date: cleanDate, subject: cleanSubject },
            update: {
              $set: {
                marks_obtained: val,
                max_marks: total,
                remarks: String(item.remarks || '').trim(),
              },
            },
            upsert: true,
          },
        });
      }
      if (ops.length > 0) {
        await SaturdayTestMark.bulkWrite(ops);
      }
      return res.json({ ok: true, saved: ops.length });
    }

    const val = Number(marksObtained);
    if (!mongoose.isValidObjectId(studentId) || !Number.isFinite(val) || val < 0) {
      return res.status(400).json({ error: 'Valid studentId and non-negative marks are required.' });
    }
    const studentExists = await User.exists({ _id: studentId, role: 'student' });
    if (!studentExists) {
      return res.status(404).json({ error: 'Student not found.' });
    }

    await SaturdayTestMark.findOneAndUpdate(
      { student_id: studentId, test_date: cleanDate, subject: cleanSubject },
      {
        $set: {
          marks_obtained: val,
          max_marks: total,
          remarks: String(remarks || '').trim(),
        },
      },
      { upsert: true }
    );
    res.json({ ok: true });
  })
);

app.delete(
  '/api/teacher/test-marks/:id',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(404).json({ error: 'Test mark not found.' });
    }
    const deleted = await SaturdayTestMark.findByIdAndDelete(id);
    if (!deleted) return res.status(404).json({ error: 'Test mark not found.' });
    res.json({ ok: true });
  })
);

app.post(
  '/api/teacher/test-marks/clear-current',
  requireRole('teacher'),
  asyncHandler(async (_req, res) => {
    const lastFridayDate = getLastFridayStr(new Date());
    const info = await SaturdayTestMark.deleteMany({ test_date: { $gte: lastFridayDate } });
    res.json({ ok: true, cleared: info.deletedCount || 0 });
  })
);

// ==================== STUDENT PORTAL ROUTES ====================
async function buildStudentDashboard(student) {
  const now = new Date();
  const currentMonthKey = getMonthKey(now);
  const prevMonthDate = new Date(now.getFullYear(), now.getMonth() - 1, 1);
  const prevMonthKey = getMonthKey(prevMonthDate);

  const prevMonthStart = `${prevMonthKey}-01`;
  const currentMonthEnd = `${currentMonthKey}-31`;
  const isFriday = now.getDay() === 5;
  const lastFridayDate = getLastFridayStr(now);
  const nextSaturdayDate = getDefaultSaturdayDateStr(now);

  const [
    currentFeeRow,
    feeHistory,
    attendanceRows,
    allAttendanceRows,
    holidayRows,
    messageRows,
    studySessions,
    studyTotals,
    saturdayMarkRows,
  ] = await Promise.all([
    FeePayment.findOne({ student_id: student._id, month_key: currentMonthKey }).lean(),
    FeePayment.find({ student_id: student._id })
      .select('month_key amount status paid_at -_id')
      .sort({ month_key: -1 })
      .limit(6)
      .lean(),
    Attendance.find({
      student_id: student._id,
      date: { $gte: prevMonthStart, $lte: currentMonthEnd },
    })
      .select('date status -_id')
      .sort({ date: 1 })
      .lean(),
    Attendance.find({ student_id: student._id }).select('status -_id').lean(),
    HolidayRequest.find({ student_id: student._id }).sort({ created_at: -1 }).lean(),
    Message.find({
      $or: [
        { target_type: 'all' },
        { target_type: 'class', target_class: student.class_level },
        { target_type: 'student', target_student_id: student._id },
      ],
    })
      .populate('sender_id', 'name')
      .sort({ created_at: -1 })
      .lean(),
    StudySession.find({ student_id: student._id })
      .sort({ completed_at: -1 })
      .limit(10)
      .lean(),
    StudySession.aggregate([
      { $match: { student_id: new mongoose.Types.ObjectId(String(student._id)) } },
      { $group: { _id: null, total_mins: { $sum: '$minutes' } } },
    ]),
    isFriday
      ? Promise.resolve([])
      : SaturdayTestMark.find({
          student_id: student._id,
          test_date: { $gte: lastFridayDate },
        })
          .sort({ test_date: -1, _id: -1 })
          .lean(),
  ]);

  const feeStatus = currentFeeRow ? currentFeeRow.status : 'unpaid';
  const feeAmount = currentFeeRow ? currentFeeRow.amount : student.monthly_fee;
  const feePaidAt = currentFeeRow ? currentFeeRow.paid_at : null;
  const todayDay = now.getDate();
  const remDay = student.fee_reminder_day || 23;

  let reminderState = 'scheduled';
  if (feeStatus === 'paid') {
    reminderState = 'paid';
  } else if (todayDay === remDay) {
    reminderState = 'due_today';
  } else if (todayDay > remDay) {
    reminderState = 'overdue';
  } else if (remDay - todayDay <= 3) {
    reminderState = 'upcoming';
  }

  let presentTotal = 0;
  let absentTotal = 0;
  let holidayTotal = 0;
  for (const row of allAttendanceRows) {
    if (row.status === 'present') presentTotal++;
    else if (row.status === 'absent') absentTotal++;
    else if (row.status === 'holiday') holidayTotal++;
  }

  return {
    student: serializeUser(student),
    fee: {
      currentMonthKey,
      amount: feeAmount,
      status: feeStatus,
      paidAt: feePaidAt,
      reminderDay: remDay,
      reminderState,
      history: feeHistory,
    },
    attendance: {
      currentMonthKey,
      prevMonthKey,
      records: attendanceRows,
      totals: {
        present: presentTotal,
        absent: absentTotal,
        holiday: holidayTotal,
      },
    },
    saturdayTests: {
      isFriday,
      lastFridayDate,
      nextSaturdayDate,
      marks: saturdayMarkRows.map((m) => ({
        id: String(m._id),
        testDate: m.test_date,
        subject: m.subject,
        marksObtained: m.marks_obtained,
        maxMarks: m.max_marks,
        remarks: m.remarks,
      })),
    },
    holidayRequests: holidayRows.map((h) => ({
      id: String(h._id),
      holidayDate: h.holiday_date,
      reason: h.reason,
      status: h.status,
      teacherNote: h.teacher_note,
      createdAt: h.created_at,
      decidedAt: h.decided_at,
    })),
    messages: messageRows.map((m) => ({
      id: String(m._id),
      targetType: m.target_type,
      targetClass: m.target_class,
      title: m.title,
      body: m.body,
      senderName: m.sender_id?.name || 'Teacher',
      createdAt: m.created_at,
    })),
    study: {
      totalMinutes: Number(studyTotals[0]?.total_mins || 0),
      sessions: studySessions.map((s) => ({
        id: String(s._id),
        subject: s.subject,
        minutes: s.minutes,
        completed_at: s.completed_at,
      })),
    },
  };
}

app.get(
  '/api/teacher/students/:id/preview',
  requireRole('teacher'),
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(404).json({ error: 'Student not found.' });
    }
    const student = await User.findOne({ _id: id, role: 'student' })
      .select('_id user_id role name class_level monthly_fee fee_reminder_day')
      .lean();
    if (!student) return res.status(404).json({ error: 'Student not found.' });
    res.json(await buildStudentDashboard(student));
  })
);

app.get(
  '/api/student/dashboard',
  requireRole('student'),
  asyncHandler(async (req, res) => {
    res.json(await buildStudentDashboard(req.user));
  })
);

app.post(
  '/api/student/holiday-request',
  requireRole('student'),
  asyncHandler(async (req, res) => {
    const { holidayDate, reason } = req.body || {};
    const cleanDate = String(holidayDate || getTodayStr()).trim();
    const cleanReason = String(reason || '').trim();
    if (!isValidYMD(cleanDate)) {
      return res.status(400).json({ error: 'Invalid holiday date format (expected YYYY-MM-DD).' });
    }
    if (!cleanReason) {
      return res.status(400).json({ error: 'Please write a reason for taking a holiday.' });
    }

    const reqDoc = await HolidayRequest.create({
      student_id: req.user._id,
      holiday_date: cleanDate,
      reason: cleanReason,
      status: 'pending',
    });

    res.status(201).json({
      request: {
        id: String(reqDoc._id),
        holidayDate: cleanDate,
        reason: cleanReason,
        status: 'pending',
      },
    });
  })
);

app.post(
  '/api/student/study-sessions',
  requireRole('student'),
  asyncHandler(async (req, res) => {
    const { subject, minutes } = req.body || {};
    const cleanSubject = String(subject || 'Deep Focus Study').trim();
    const mins = Number(minutes);
    if (!Number.isFinite(mins) || mins <= 0) {
      return res.status(400).json({ error: 'Minutes must be greater than 0.' });
    }

    const session = await StudySession.create({
      student_id: req.user._id,
      subject: cleanSubject,
      minutes: Math.round(mins),
    });

    res.status(201).json({ id: String(session._id) });
  })
);

// Serve Frontend build locally if present; otherwise respond cleanly to root health checks on Render
const distPath = path.join(__dirname, '..', 'Frontend', 'dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('/{*splat}', (_req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });
} else {
  app.get('/', (_req, res) => {
    res.json({ ok: true, service: 'sr-class-backend' });
  });
}

app.use((err, _req, res, _next) => {
  if (err?.type === 'entity.parse.failed' || err instanceof SyntaxError) {
    return res.status(400).json({ error: 'Invalid JSON request body.' });
  }
  if (err?.name === 'ValidationError' || err?.name === 'CastError') {
    return res.status(400).json({ error: err.message || 'Invalid request data.' });
  }
  if (err?.code === 11000) {
    return res.status(409).json({ error: 'Duplicate record already exists.' });
  }
  console.error('Server error:', err);
  res.status(500).json({
    error: isProd ? 'Internal server error.' : err?.message || 'Internal server error.',
  });
});

// Start HTTP server when running as a Node.js web service (e.g. Render / local)
if (!process.env.VERCEL) {
  // Validate required production secrets early before accepting requests
  getTokenSecret();
  connectDB()
    .then(() => {
      app.listen(PORT, '0.0.0.0', () => {
        console.log(`SR Class server running on port ${PORT}`);
      });
    })
    .catch((err) => {
      console.error('Failed to start server:', err.message);
      process.exit(1);
    });
}

export default app;
