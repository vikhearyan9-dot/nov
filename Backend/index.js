import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  db,
  initDatabase,
  hashPassword,
  verifyPassword,
  encryptCredential,
  decryptCredential,
} from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
initDatabase();

const app = express();
app.set('trust proxy', 1);
app.use(express.json());

// Configure CORS for cross-origin frontend deployments (e.g. Vercel -> Render)
const configuredOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const corsOptions = {
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    const normalized = origin.replace(/\/+$/, '');
    if (
      configuredOrigins.length === 0 ||
      configuredOrigins.includes('*') ||
      configuredOrigins.includes(normalized)
    ) {
      return callback(null, true);
    }
    return callback(null, false);
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true,
};

app.use(cors(corsOptions));
app.options('/{*splat}', cors(corsOptions));

app.get('/api/health', (_req, res) => {
  const row = db.prepare('SELECT COUNT(*) AS cnt FROM users').get();
  res.json({ ok: true, runtime: 'node-sqlite', users: Number(row?.cnt || 0) });
});

const PORT = process.env.PORT || 3000;
const TOKEN_SECRET =
  process.env.SR_TOKEN_SECRET ||
  process.env.JWT_SECRET ||
  'sr-class-session-hmac-secret-2026';

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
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

function getAuthUser(req) {
  const cookies = parseCookies(req);
  const authHeader = req.headers.authorization;
  const token =
    (authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null) ||
    cookies.sr_token;
  const payload = verifyToken(token);
  if (!payload) return null;
  const user = db
    .prepare(
      'SELECT id, user_id, role, name, class_level, monthly_fee, fee_reminder_day FROM users WHERE id = ?'
    )
    .get(payload.id);
  return user || null;
}

function requireAuth(req, res, next) {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ error: 'Authentication required' });
  req.user = user;
  next();
}

function requireRole(role) {
  return (req, res, next) => {
    const user = getAuthUser(req);
    if (!user) return res.status(401).json({ error: 'Authentication required' });
    if (user.role !== role) return res.status(403).json({ error: 'Access denied' });
    req.user = user;
    next();
  };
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
 * Every Friday this advances to today's Friday, automatically clearing the
 * prior week's Saturday test marks from the student's active display.
 */
function getLastFridayStr(refDate = new Date()) {
  const d = new Date(refDate.getFullYear(), refDate.getMonth(), refDate.getDate());
  const diff = (d.getDay() - 5 + 7) % 7;
  d.setDate(d.getDate() - diff);
  return formatLocalYMD(d);
}

/**
 * Default Saturday test date for the current weekly cycle:
 * - On Friday: tomorrow's upcoming Saturday
 * - On Saturday: today
 * - Sun..Thu: the most recent Saturday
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
    id: u.id,
    userId: u.user_id,
    role: u.role,
    name: u.name,
    classLevel: u.class_level,
    monthlyFee: u.monthly_fee,
    feeReminderDay: u.fee_reminder_day,
  };
}

// ==================== AUTH ROUTES ====================
app.post('/api/auth/login', (req, res) => {
  const { userId, password } = req.body || {};
  const cleanId = String(userId || '').trim();
  const rawPass = String(password || '');
  const trimmedPass = rawPass.trim();
  if (!cleanId || !rawPass) {
    return res.status(400).json({ error: 'User ID / Username and Password are required.' });
  }

  // Match exact User ID first (case-insensitive), then fallback to Full Name / Username
  const byId = db.prepare('SELECT * FROM users WHERE user_id = ? COLLATE NOCASE').all(cleanId);
  const byName = db.prepare('SELECT * FROM users WHERE TRIM(name) = ? COLLATE NOCASE').all(cleanId);
  const candidates = [...byId, ...byName.filter((u) => !byId.some((b) => b.id === u.id))];

  const user = candidates.find(
    (candidate) =>
      verifyPassword(rawPass, candidate.password_hash) ||
      (trimmedPass && trimmedPass !== rawPass && verifyPassword(trimmedPass, candidate.password_hash))
  );

  if (!user) {
    return res.status(401).json({ error: 'Invalid User ID / Username or Password.' });
  }

  const token = signToken({
    id: user.id,
    role: user.role,
    exp: Date.now() + 1000 * 60 * 60 * 24 * 7, // 7 days
  });

  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const isCrossOrigin = Boolean(req.headers.origin && !req.headers.origin.includes('localhost'));
  const cookieAttrs = isCrossOrigin && isHttps
    ? 'HttpOnly; Path=/; SameSite=None; Secure'
    : `HttpOnly; Path=/; SameSite=Lax${isHttps ? '; Secure' : ''}`;

  res.setHeader(
    'Set-Cookie',
    `sr_token=${encodeURIComponent(token)}; ${cookieAttrs}; Max-Age=${60 * 60 * 24 * 7}`
  );
  res.json({ user: serializeUser(user), token });
});

app.post('/api/auth/logout', (req, res) => {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const isCrossOrigin = Boolean(req.headers.origin && !req.headers.origin.includes('localhost'));
  const cookieAttrs = isCrossOrigin && isHttps
    ? 'HttpOnly; Path=/; SameSite=None; Secure'
    : `HttpOnly; Path=/; SameSite=Lax${isHttps ? '; Secure' : ''}`;
  res.setHeader('Set-Cookie', `sr_token=; ${cookieAttrs}; Max-Age=0`);
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: serializeUser(req.user) });
});

app.post('/api/teacher/change-password', requireRole('teacher'), (req, res) => {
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

  const teacher = db.prepare("SELECT * FROM users WHERE id = ? AND role = 'teacher'").get(req.user.id);
  if (!teacher) {
    return res.status(404).json({ error: 'Teacher account not found.' });
  }

  const currentValid =
    verifyPassword(rawCurrent, teacher.password_hash) ||
    (trimmedCurrent && trimmedCurrent !== rawCurrent && verifyPassword(trimmedCurrent, teacher.password_hash));
  if (!currentValid) {
    return res.status(400).json({ error: 'Current password is incorrect.' });
  }

  db.prepare('UPDATE users SET password_hash = ?, password_enc = ? WHERE id = ?').run(
    hashPassword(cleanNew),
    encryptCredential(cleanNew),
    teacher.id
  );

  res.json({ ok: true });
});

// ==================== TEACHER ADMIN ROUTES ====================
app.get('/api/teacher/students', requireRole('teacher'), (req, res) => {
  const classLevel = req.query.classLevel ? Number(req.query.classLevel) : null;
  const search = req.query.search ? String(req.query.search).trim().toLowerCase() : '';
  const date = req.query.date ? String(req.query.date) : getTodayStr();
  const monthKey = req.query.month ? String(req.query.month) : getMonthKey();

  let sql = `
    SELECT u.*,
      a.status AS attendance_status,
      fp.status AS fee_status,
      fp.paid_at AS fee_paid_at
    FROM users u
    LEFT JOIN attendance a ON a.student_id = u.id AND a.date = ?
    LEFT JOIN fee_payments fp ON fp.student_id = u.id AND fp.month_key = ?
    WHERE u.role = 'student'
  `;
  const params = [date, monthKey];

  if (classLevel && classLevel >= 1 && classLevel <= 12) {
    sql += ' AND u.class_level = ?';
    params.push(classLevel);
  }
  if (search) {
    sql += ' AND (LOWER(u.name) LIKE ? OR LOWER(u.user_id) LIKE ?)';
    params.push(`%${search}%`, `%${search}%`);
  }
  sql += ' ORDER BY u.class_level ASC, u.name ASC';

  const rows = db.prepare(sql).all(...params);
  const students = rows.map((r) => ({
    id: r.id,
    userId: r.user_id,
    assignedPassword: decryptCredential(r.password_enc),
    name: r.name,
    classLevel: r.class_level,
    monthlyFee: r.monthly_fee,
    feeReminderDay: r.fee_reminder_day,
    attendanceStatus: r.attendance_status || 'unmarked',
    feeStatus: r.fee_status || 'unpaid',
    feePaidAt: r.fee_paid_at || null,
    createdAt: r.created_at,
  }));

  res.json({ students, date, monthKey });
});

app.post('/api/teacher/students', requireRole('teacher'), (req, res) => {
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

  const existing = db
    .prepare('SELECT id FROM users WHERE user_id = ? COLLATE NOCASE')
    .get(cleanUserId);
  if (existing) {
    return res.status(409).json({ error: `User ID "${cleanUserId}" is already in use.` });
  }

  const result = db
    .prepare(
      `INSERT INTO users (user_id, password_hash, password_enc, role, name, class_level, monthly_fee, fee_reminder_day)
       VALUES (?, ?, ?, 'student', ?, ?, ?, ?)`
    )
    .run(
      cleanUserId,
      hashPassword(cleanPass),
      encryptCredential(cleanPass),
      cleanName,
      cls,
      fee,
      remDay
    );

  const studentId = Number(result.lastInsertRowid);
  const currentMonth = getMonthKey();
  db.prepare(
    `INSERT OR IGNORE INTO fee_payments (student_id, month_key, amount, status)
     VALUES (?, ?, ?, 'unpaid')`
  ).run(studentId, currentMonth, fee);

  res.status(201).json({
    student: {
      id: studentId,
      userId: cleanUserId,
      assignedPassword: cleanPass,
      name: cleanName,
      classLevel: cls,
      monthlyFee: fee,
      feeReminderDay: remDay,
    },
  });
});

app.put('/api/teacher/students/:id', requireRole('teacher'), (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare("SELECT * FROM users WHERE id = ? AND role = 'student'").get(id);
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

  const clash = db
    .prepare('SELECT id FROM users WHERE user_id = ? COLLATE NOCASE AND id != ?')
    .get(nextUserId, id);
  if (clash) {
    return res.status(409).json({ error: `User ID "${nextUserId}" is already in use.` });
  }

  let nextHash = existing.password_hash;
  let nextEnc = existing.password_enc;
  if (password && String(password).trim()) {
    const cleanPass = String(password).trim();
    nextHash = hashPassword(cleanPass);
    nextEnc = encryptCredential(cleanPass);
  }

  db.prepare(
    `UPDATE users
     SET user_id = ?, password_hash = ?, password_enc = ?, name = ?, class_level = ?, monthly_fee = ?, fee_reminder_day = ?
     WHERE id = ?`
  ).run(nextUserId, nextHash, nextEnc, nextName, nextCls, nextFee, nextRemDay, id);

  // Sync current month unpaid fee amount if not paid yet
  const currentMonth = getMonthKey();
  db.prepare(
    `UPDATE fee_payments SET amount = ?, updated_at = CURRENT_TIMESTAMP
     WHERE student_id = ? AND month_key = ? AND status = 'unpaid'`
  ).run(nextFee, id, currentMonth);

  res.json({ ok: true });
});

app.delete('/api/teacher/students/:id', requireRole('teacher'), (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare("DELETE FROM users WHERE id = ? AND role = 'student'").run(id);
  if (info.changes === 0) return res.status(404).json({ error: 'Student not found.' });
  res.json({ ok: true });
});

app.post('/api/teacher/attendance', requireRole('teacher'), (req, res) => {
  const { studentId, classLevel, date, status } = req.body || {};
  const targetDate = date ? String(date) : getTodayStr();
  if (!['present', 'absent', 'holiday'].includes(status)) {
    return res.status(400).json({ error: 'Invalid attendance status.' });
  }

  const upsert = db.prepare(`
    INSERT INTO attendance (student_id, date, status, marked_by, updated_at)
    VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(student_id, date)
    DO UPDATE SET status = excluded.status, marked_by = excluded.marked_by, updated_at = CURRENT_TIMESTAMP
  `);

  if (studentId) {
    upsert.run(Number(studentId), targetDate, status, req.user.id);
  } else {
    // Bulk update for classLevel or all students
    let students;
    if (classLevel && Number(classLevel) >= 1 && Number(classLevel) <= 12) {
      students = db
        .prepare("SELECT id FROM users WHERE role = 'student' AND class_level = ?")
        .all(Number(classLevel));
    } else {
      students = db.prepare("SELECT id FROM users WHERE role = 'student'").all();
    }
    for (const s of students) {
      upsert.run(s.id, targetDate, status, req.user.id);
    }
  }
  res.json({ ok: true, date: targetDate, status });
});

app.post('/api/teacher/attendance/mark-remaining-present', requireRole('teacher'), (req, res) => {
  const { classLevel, date } = req.body || {};
  const targetDate = date ? String(date) : getTodayStr();

  let students;
  if (classLevel && Number(classLevel) >= 1 && Number(classLevel) <= 12) {
    students = db
      .prepare("SELECT id FROM users WHERE role = 'student' AND class_level = ?")
      .all(Number(classLevel));
  } else {
    students = db.prepare("SELECT id FROM users WHERE role = 'student'").all();
  }

  const insertIgnore = db.prepare(`
    INSERT OR IGNORE INTO attendance (student_id, date, status, marked_by)
    VALUES (?, ?, 'present', ?)
  `);
  for (const s of students) {
    insertIgnore.run(s.id, targetDate, req.user.id);
  }
  res.json({ ok: true, date: targetDate });
});

app.get('/api/teacher/fees', requireRole('teacher'), (req, res) => {
  const monthKey = req.query.month ? String(req.query.month) : getMonthKey();
  const classLevel = req.query.classLevel ? Number(req.query.classLevel) : null;

  let sql = `
    SELECT u.id, u.user_id, u.name, u.class_level, u.monthly_fee, u.fee_reminder_day,
      COALESCE(fp.status, 'unpaid') AS fee_status,
      COALESCE(fp.amount, u.monthly_fee) AS fee_amount,
      fp.paid_at
    FROM users u
    LEFT JOIN fee_payments fp ON fp.student_id = u.id AND fp.month_key = ?
    WHERE u.role = 'student'
  `;
  const params = [monthKey];
  if (classLevel && classLevel >= 1 && classLevel <= 12) {
    sql += ' AND u.class_level = ?';
    params.push(classLevel);
  }
  sql += ' ORDER BY u.class_level ASC, u.name ASC';

  const rows = db.prepare(sql).all(...params);
  const paid = [];
  const unpaid = [];
  let totalCollected = 0;
  let totalPending = 0;

  for (const r of rows) {
    const item = {
      id: r.id,
      userId: r.user_id,
      name: r.name,
      classLevel: r.class_level,
      amount: r.fee_amount,
      feeReminderDay: r.fee_reminder_day,
      status: r.fee_status,
      paidAt: r.paid_at,
    };
    if (r.fee_status === 'paid') {
      paid.push(item);
      totalCollected += Number(r.fee_amount || 0);
    } else {
      unpaid.push(item);
      totalPending += Number(r.fee_amount || 0);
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
});

app.post('/api/teacher/fees/toggle', requireRole('teacher'), (req, res) => {
  const { studentId, monthKey, status } = req.body || {};
  const mKey = monthKey ? String(monthKey) : getMonthKey();
  if (!studentId || !['paid', 'unpaid'].includes(status)) {
    return res.status(400).json({ error: 'studentId and valid status (paid/unpaid) required.' });
  }
  const student = db
    .prepare("SELECT id, monthly_fee FROM users WHERE id = ? AND role = 'student'")
    .get(Number(studentId));
  if (!student) return res.status(404).json({ error: 'Student not found.' });

  const paidAt = status === 'paid' ? new Date().toISOString() : null;
  db.prepare(
    `INSERT INTO fee_payments (student_id, month_key, amount, status, paid_at, updated_at)
     VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
     ON CONFLICT(student_id, month_key)
     DO UPDATE SET status = excluded.status, amount = excluded.amount, paid_at = excluded.paid_at, updated_at = CURRENT_TIMESTAMP`
  ).run(student.id, mKey, student.monthly_fee, status, paidAt);

  res.json({ ok: true, status, paidAt });
});

app.get('/api/teacher/holidays', requireRole('teacher'), (_req, res) => {
  const rows = db
    .prepare(
      `SELECT hr.*, u.name AS student_name, u.user_id AS student_user_id, u.class_level
       FROM holiday_requests hr
       JOIN users u ON u.id = hr.student_id
       ORDER BY CASE hr.status WHEN 'pending' THEN 0 ELSE 1 END, hr.created_at DESC`
    )
    .all();

  res.json({
    requests: rows.map((r) => ({
      id: r.id,
      studentId: r.student_id,
      studentName: r.student_name,
      studentUserId: r.student_user_id,
      classLevel: r.class_level,
      holidayDate: r.holiday_date,
      reason: r.reason,
      status: r.status,
      teacherNote: r.teacher_note,
      createdAt: r.created_at,
      decidedAt: r.decided_at,
    })),
  });
});

app.post('/api/teacher/holidays/:id/decide', requireRole('teacher'), (req, res) => {
  const id = Number(req.params.id);
  const { decision, teacherNote } = req.body || {};
  if (!['approved', 'denied'].includes(decision)) {
    return res.status(400).json({ error: 'Decision must be approved or denied.' });
  }

  const reqRow = db.prepare('SELECT * FROM holiday_requests WHERE id = ?').get(id);
  if (!reqRow) return res.status(404).json({ error: 'Holiday request not found.' });

  const decidedAt = new Date().toISOString();
  db.prepare(
    `UPDATE holiday_requests
     SET status = ?, teacher_note = ?, decided_at = ?
     WHERE id = ?`
  ).run(decision, String(teacherNote || '').trim(), decidedAt, id);

  res.json({ ok: true, decision, decidedAt });
});

app.get('/api/teacher/messages', requireRole('teacher'), (_req, res) => {
  const rows = db
    .prepare(
      `SELECT m.*, u.name AS target_student_name, u.user_id AS target_student_user_id
       FROM messages m
       LEFT JOIN users u ON u.id = m.target_student_id
       ORDER BY m.created_at DESC`
    )
    .all();
  res.json({
    messages: rows.map((m) => ({
      id: m.id,
      targetType: m.target_type,
      targetClass: m.target_class,
      targetStudentId: m.target_student_id,
      targetStudentName: m.target_student_name,
      targetStudentUserId: m.target_student_user_id,
      title: m.title,
      body: m.body,
      createdAt: m.created_at,
    })),
  });
});

app.post('/api/teacher/messages', requireRole('teacher'), (req, res) => {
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
    stuId = Number(targetStudentId);
    const exists = db.prepare("SELECT id FROM users WHERE id = ? AND role = 'student'").get(stuId);
    if (!exists) return res.status(404).json({ error: 'Target student not found.' });
  }

  const info = db
    .prepare(
      `INSERT INTO messages (sender_id, target_type, target_class, target_student_id, title, body)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .run(req.user.id, targetType, cls, stuId, cleanTitle, cleanBody);

  res.status(201).json({ id: Number(info.lastInsertRowid) });
});

app.delete('/api/teacher/messages/:id', requireRole('teacher'), (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM messages WHERE id = ?').run(id);
  if (info.changes === 0) return res.status(404).json({ error: 'Message not found.' });
  res.json({ ok: true });
});

// ==================== SATURDAY TEST MARKS (TEACHER) ====================
app.get('/api/teacher/test-marks', requireRole('teacher'), (req, res) => {
  const now = new Date();
  const lastFridayDate = getLastFridayStr(now);
  const defaultSaturdayDate = getDefaultSaturdayDateStr(now);
  const testDate = req.query.testDate ? String(req.query.testDate) : defaultSaturdayDate;
  const classLevel = req.query.classLevel ? Number(req.query.classLevel) : null;
  const search = req.query.search ? String(req.query.search).trim().toLowerCase() : '';

  let studentSql = `
    SELECT u.id, u.user_id, u.name, u.class_level
    FROM users u
    WHERE u.role = 'student'
  `;
  const params = [];
  if (classLevel && classLevel >= 1 && classLevel <= 12) {
    studentSql += ' AND u.class_level = ?';
    params.push(classLevel);
  }
  if (search) {
    studentSql += ' AND (LOWER(u.name) LIKE ? OR LOWER(u.user_id) LIKE ?)';
    params.push(`%${search}%`, `%${search}%`);
  }
  studentSql += ' ORDER BY u.class_level ASC, u.name ASC';
  const students = db.prepare(studentSql).all(...params);

  // Marks for the active cycle (since last Friday) or matching selected testDate
  let marksSql = `
    SELECT stm.*, u.name AS student_name, u.user_id AS student_user_id, u.class_level
    FROM saturday_test_marks stm
    JOIN users u ON u.id = stm.student_id
    WHERE stm.test_date >= ?
  `;
  const mParams = [lastFridayDate];
  if (classLevel && classLevel >= 1 && classLevel <= 12) {
    marksSql += ' AND u.class_level = ?';
    mParams.push(classLevel);
  }
  marksSql += ' ORDER BY stm.test_date DESC, u.class_level ASC, u.name ASC';
  const activeMarks = db.prepare(marksSql).all(...mParams);

  const selectedDateMarks = db
    .prepare('SELECT * FROM saturday_test_marks WHERE test_date = ?')
    .all(testDate);
  const byStudentId = new Map();
  for (const m of selectedDateMarks) {
    byStudentId.set(m.student_id, m);
  }

  res.json({
    testDate,
    defaultSaturdayDate,
    lastFridayDate,
    isFriday: now.getDay() === 5,
    students: students.map((s) => {
      const m = byStudentId.get(s.id);
      return {
        id: s.id,
        userId: s.user_id,
        name: s.name,
        classLevel: s.class_level,
        mark: m
          ? {
              id: m.id,
              testDate: m.test_date,
              subject: m.subject,
              marksObtained: m.marks_obtained,
              maxMarks: m.max_marks,
              remarks: m.remarks,
            }
          : null,
      };
    }),
    activeMarks: activeMarks.map((m) => ({
      id: m.id,
      studentId: m.student_id,
      studentName: m.student_name,
      studentUserId: m.student_user_id,
      classLevel: m.class_level,
      testDate: m.test_date,
      subject: m.subject,
      marksObtained: m.marks_obtained,
      maxMarks: m.max_marks,
      remarks: m.remarks,
    })),
  });
});

app.post('/api/teacher/test-marks', requireRole('teacher'), (req, res) => {
  const { studentId, testDate, subject, marksObtained, maxMarks, remarks, entries } = req.body || {};
  const cleanDate = String(testDate || getDefaultSaturdayDateStr()).trim();
  const cleanSubject = String(subject || 'Saturday Weekly Test').trim();
  const total = Number(maxMarks ?? 100);

  if (!Number.isFinite(total) || total <= 0) {
    return res.status(400).json({ error: 'Max marks must be greater than 0.' });
  }

  const upsert = db.prepare(`
    INSERT INTO saturday_test_marks (student_id, test_date, subject, marks_obtained, max_marks, remarks, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(student_id, test_date, subject)
    DO UPDATE SET marks_obtained = excluded.marks_obtained, max_marks = excluded.max_marks, remarks = excluded.remarks, updated_at = CURRENT_TIMESTAMP
  `);

  if (Array.isArray(entries)) {
    let saved = 0;
    for (const item of entries) {
      if (item.marksObtained === '' || item.marksObtained === null || item.marksObtained === undefined) {
        continue;
      }
      const val = Number(item.marksObtained);
      if (!Number.isFinite(val) || val < 0) continue;
      upsert.run(
        Number(item.studentId),
        cleanDate,
        cleanSubject,
        val,
        total,
        String(item.remarks || '').trim()
      );
      saved++;
    }
    return res.json({ ok: true, saved });
  }

  const val = Number(marksObtained);
  if (!studentId || !Number.isFinite(val) || val < 0) {
    return res.status(400).json({ error: 'Valid studentId and non-negative marks are required.' });
  }

  upsert.run(Number(studentId), cleanDate, cleanSubject, val, total, String(remarks || '').trim());
  res.json({ ok: true });
});

app.delete('/api/teacher/test-marks/:id', requireRole('teacher'), (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM saturday_test_marks WHERE id = ?').run(id);
  if (info.changes === 0) return res.status(404).json({ error: 'Test mark not found.' });
  res.json({ ok: true });
});

app.post('/api/teacher/test-marks/clear-current', requireRole('teacher'), (_req, res) => {
  const lastFridayDate = getLastFridayStr(new Date());
  const info = db.prepare('DELETE FROM saturday_test_marks WHERE test_date >= ?').run(lastFridayDate);
  res.json({ ok: true, cleared: info.changes });
});

// ==================== STUDENT PORTAL ROUTES ====================
function buildStudentDashboard(student) {
  const now = new Date();
  const currentMonthKey = getMonthKey(now);
  const prevMonthDate = new Date(now.getFullYear(), now.getMonth() - 1, 1);
  const prevMonthKey = getMonthKey(prevMonthDate);

  // Fee status & monthly reminder
  const currentFeeRow = db
    .prepare('SELECT * FROM fee_payments WHERE student_id = ? AND month_key = ?')
    .get(student.id, currentMonthKey);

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

  const feeHistory = db
    .prepare(
      'SELECT month_key, amount, status, paid_at FROM fee_payments WHERE student_id = ? ORDER BY month_key DESC LIMIT 6'
    )
    .all(student.id);

  // Attendance for previous month and current month
  const prevMonthStart = `${prevMonthKey}-01`;
  const currentMonthEnd = `${currentMonthKey}-31`;
  const attendanceRows = db
    .prepare(
      `SELECT date, status FROM attendance
       WHERE student_id = ? AND date >= ? AND date <= ?
       ORDER BY date ASC`
    )
    .all(student.id, prevMonthStart, currentMonthEnd);

  const allAttendanceStats = db
    .prepare(
      `SELECT
        SUM(CASE WHEN status = 'present' THEN 1 ELSE 0 END) AS present_total,
        SUM(CASE WHEN status = 'absent' THEN 1 ELSE 0 END) AS absent_total,
        SUM(CASE WHEN status = 'holiday' THEN 1 ELSE 0 END) AS holiday_total
       FROM attendance WHERE student_id = ?`
    )
    .get(student.id);

  // Holiday requests
  const holidayRows = db
    .prepare(
      `SELECT id, holiday_date, reason, status, teacher_note, created_at, decided_at
       FROM holiday_requests
       WHERE student_id = ?
       ORDER BY created_at DESC`
    )
    .all(student.id);

  // Class-specific & all messages
  const messageRows = db
    .prepare(
      `SELECT m.id, m.target_type, m.target_class, m.title, m.body, m.created_at, u.name AS sender_name
       FROM messages m
       JOIN users u ON u.id = m.sender_id
       WHERE m.target_type = 'all'
          OR (m.target_type = 'class' AND m.target_class = ?)
          OR (m.target_type = 'student' AND m.target_student_id = ?)
       ORDER BY m.created_at DESC`
    )
    .all(student.class_level, student.id);

  // Study focus sessions
  const studySessions = db
    .prepare(
      `SELECT id, subject, minutes, completed_at
       FROM study_sessions
       WHERE student_id = ?
       ORDER BY completed_at DESC LIMIT 10`
    )
    .all(student.id);

  const totalStudyMinutesRow = db
    .prepare('SELECT COALESCE(SUM(minutes), 0) AS total_mins FROM study_sessions WHERE student_id = ?')
    .get(student.id);

  // Saturday Test Marks (automatically empty every Friday for the upcoming Saturday exam)
  const isFriday = now.getDay() === 5;
  const lastFridayDate = getLastFridayStr(now);
  const nextSaturdayDate = getDefaultSaturdayDateStr(now);
  const saturdayMarkRows = isFriday
    ? []
    : db
        .prepare(
          `SELECT id, test_date, subject, marks_obtained, max_marks, remarks
           FROM saturday_test_marks
           WHERE student_id = ? AND test_date >= ?
           ORDER BY test_date DESC, id DESC`
        )
        .all(student.id, lastFridayDate);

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
        present: Number(allAttendanceStats?.present_total || 0),
        absent: Number(allAttendanceStats?.absent_total || 0),
        holiday: Number(allAttendanceStats?.holiday_total || 0),
      },
    },
    saturdayTests: {
      isFriday,
      lastFridayDate,
      nextSaturdayDate,
      marks: saturdayMarkRows.map((m) => ({
        id: m.id,
        testDate: m.test_date,
        subject: m.subject,
        marksObtained: m.marks_obtained,
        maxMarks: m.max_marks,
        remarks: m.remarks,
      })),
    },
    holidayRequests: holidayRows.map((h) => ({
      id: h.id,
      holidayDate: h.holiday_date,
      reason: h.reason,
      status: h.status,
      teacherNote: h.teacher_note,
      createdAt: h.created_at,
      decidedAt: h.decided_at,
    })),
    messages: messageRows.map((m) => ({
      id: m.id,
      targetType: m.target_type,
      targetClass: m.target_class,
      title: m.title,
      body: m.body,
      senderName: m.sender_name,
      createdAt: m.created_at,
    })),
    study: {
      totalMinutes: Number(totalStudyMinutesRow?.total_mins || 0),
      sessions: studySessions,
    },
  };
}

app.get('/api/teacher/students/:id/preview', requireRole('teacher'), (req, res) => {
  const id = Number(req.params.id);
  const student = db
    .prepare(
      "SELECT id, user_id, role, name, class_level, monthly_fee, fee_reminder_day FROM users WHERE id = ? AND role = 'student'"
    )
    .get(id);
  if (!student) return res.status(404).json({ error: 'Student not found.' });
  res.json(buildStudentDashboard(student));
});

app.get('/api/student/dashboard', requireRole('student'), (req, res) => {
  res.json(buildStudentDashboard(req.user));
});

app.post('/api/student/holiday-request', requireRole('student'), (req, res) => {
  const { holidayDate, reason } = req.body || {};
  const cleanDate = String(holidayDate || getTodayStr()).trim();
  const cleanReason = String(reason || '').trim();
  if (!cleanReason) {
    return res.status(400).json({ error: 'Please write a reason for taking a holiday.' });
  }

  const info = db
    .prepare(
      `INSERT INTO holiday_requests (student_id, holiday_date, reason, status)
       VALUES (?, ?, ?, 'pending')`
    )
    .run(req.user.id, cleanDate, cleanReason);

  res.status(201).json({
    request: {
      id: Number(info.lastInsertRowid),
      holidayDate: cleanDate,
      reason: cleanReason,
      status: 'pending',
    },
  });
});

app.post('/api/student/study-sessions', requireRole('student'), (req, res) => {
  const { subject, minutes } = req.body || {};
  const cleanSubject = String(subject || 'Deep Focus Study').trim();
  const mins = Number(minutes);
  if (!Number.isFinite(mins) || mins <= 0) {
    return res.status(400).json({ error: 'Minutes must be greater than 0.' });
  }

  const info = db
    .prepare(`INSERT INTO study_sessions (student_id, subject, minutes) VALUES (?, ?, ?)`)
    .run(req.user.id, cleanSubject, Math.round(mins));

  res.status(201).json({ id: Number(info.lastInsertRowid) });
});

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

app.listen(PORT, () => {
  console.log(`SR Class server running at http://localhost:${PORT}`);
});
