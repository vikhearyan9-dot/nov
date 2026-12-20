import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rawDbEnv = (process.env.DATABASE_PATH || process.env.DATABASE_URL || '').trim();
const resolvedDbEnv = rawDbEnv.startsWith('file:') ? rawDbEnv.slice(5) : rawDbEnv;
const DB_PATH = resolvedDbEnv
  ? path.isAbsolute(resolvedDbEnv)
    ? resolvedDbEnv
    : path.resolve(__dirname, resolvedDbEnv)
  : path.join(__dirname, 'sr-class.db');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

export const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA foreign_keys = ON;');
db.exec('PRAGMA journal_mode = WAL;');

// Derive a deterministic local encryption key from environment secret
// so teacher can view/verify credentials they created for students.
const SECRET =
  process.env.SR_SECRET ||
  process.env.CREDENTIAL_SECRET ||
  'sr-class-luxurious-study-platform-2026-key';
const ENC_KEY = crypto.createHash('sha256').update(SECRET).digest();

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash.split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function encryptCredential(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptCredential(payload) {
  if (!payload) return '';
  try {
    const [ivHex, tagHex, dataHex] = payload.split(':');
    const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataHex, 'hex')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  } catch {
    return '';
  }
}

export function initDatabase() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      password_enc TEXT,
      role TEXT NOT NULL CHECK(role IN ('teacher', 'student')),
      name TEXT NOT NULL,
      class_level INTEGER CHECK(class_level IS NULL OR (class_level >= 1 AND class_level <= 12)),
      monthly_fee REAL NOT NULL DEFAULT 0,
      fee_reminder_day INTEGER NOT NULL DEFAULT 23 CHECK(fee_reminder_day >= 1 AND fee_reminder_day <= 31),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS fee_payments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      month_key TEXT NOT NULL,
      amount REAL NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('paid', 'unpaid')),
      paid_at TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(student_id, month_key)
    );

    CREATE TABLE IF NOT EXISTS attendance (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      date TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('present', 'absent', 'holiday')),
      marked_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(student_id, date)
    );

    CREATE TABLE IF NOT EXISTS holiday_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      holiday_date TEXT NOT NULL,
      reason TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'denied')),
      teacher_note TEXT DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      decided_at TEXT
    );

    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      target_type TEXT NOT NULL CHECK(target_type IN ('all', 'class', 'student')),
      target_class INTEGER CHECK(target_class IS NULL OR (target_class >= 1 AND target_class <= 12)),
      target_student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS study_sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      subject TEXT NOT NULL,
      minutes INTEGER NOT NULL,
      completed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS saturday_test_marks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      test_date TEXT NOT NULL,
      subject TEXT NOT NULL DEFAULT 'Saturday Weekly Test',
      marks_obtained REAL NOT NULL,
      max_marks REAL NOT NULL DEFAULT 100,
      remarks TEXT DEFAULT '',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(student_id, test_date, subject)
    );
  `);

  db.prepare(
    "UPDATE users SET name = 'SR Class Admin' WHERE role = 'teacher' AND name = 'Prof. S. R. Sharma'"
  ).run();

  // Migrate legacy default teacher credentials to teacher01 / madam
  const legacyTeacher = db
    .prepare("SELECT id FROM users WHERE user_id = 'SR-TEACHER' AND role = 'teacher'")
    .get();
  const newTeacher = db
    .prepare("SELECT id FROM users WHERE user_id = 'teacher01' COLLATE NOCASE")
    .get();
  if (legacyTeacher && !newTeacher) {
    db.prepare(
      'UPDATE users SET user_id = ?, password_hash = ?, password_enc = ? WHERE id = ?'
    ).run('teacher01', hashPassword('madam'), encryptCredential('madam'), legacyTeacher.id);
  }

  seedInitialData();
}

function formatDate(d) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function getMonthKey(d) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  return `${y}-${m}`;
}

function seedInitialData() {
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM users').get();
  if (countRow.cnt > 0) return;

  const insertUser = db.prepare(`
    INSERT INTO users (user_id, password_hash, password_enc, role, name, class_level, monthly_fee, fee_reminder_day)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const defaultTeacherId = (process.env.DEFAULT_TEACHER_ID || 'teacher01').trim();
  const defaultTeacherPass = process.env.DEFAULT_TEACHER_PASSWORD || 'madam';

  const teacherRes = insertUser.run(
    defaultTeacherId,
    hashPassword(defaultTeacherPass),
    encryptCredential(defaultTeacherPass),
    'teacher',
    'SR Class Admin',
    null,
    0,
    1
  );
  const teacherId = Number(teacherRes.lastInsertRowid);

  const sampleStudents = [
    { userId: 'SR-0901', pass: 'arjun123', name: 'Arjun Verma', cls: 9, fee: 2500, remDay: 23, paidThisMonth: false },
    { userId: 'SR-0902', pass: 'ananya123', name: 'Ananya Deshmukh', cls: 9, fee: 2500, remDay: 23, paidThisMonth: true },
    { userId: 'SR-1001', pass: 'rohan123', name: 'Rohan Kulkarni', cls: 10, fee: 3200, remDay: 10, paidThisMonth: true },
    { userId: 'SR-1002', pass: 'meera123', name: 'Meera Nair', cls: 10, fee: 3200, remDay: 23, paidThisMonth: false },
    { userId: 'SR-1201', pass: 'kabir123', name: 'Kabir Malhotra', cls: 12, fee: 4500, remDay: 5, paidThisMonth: true },
    { userId: 'SR-0601', pass: 'diya123', name: 'Diya Patel', cls: 6, fee: 1800, remDay: 15, paidThisMonth: false },
    { userId: 'SR-0301', pass: 'aarav123', name: 'Aarav Joshi', cls: 3, fee: 1500, remDay: 23, paidThisMonth: true },
  ];

  const today = new Date();
  const currentMonthKey = getMonthKey(today);
  const prevMonthDate = new Date(today.getFullYear(), today.getMonth() - 1, 1);
  const prevMonthKey = getMonthKey(prevMonthDate);

  const insertFee = db.prepare(`
    INSERT INTO fee_payments (student_id, month_key, amount, status, paid_at)
    VALUES (?, ?, ?, ?, ?)
  `);

  const insertAtt = db.prepare(`
    INSERT OR IGNORE INTO attendance (student_id, date, status, marked_by)
    VALUES (?, ?, ?, ?)
  `);

  const studentIds = [];

  for (let idx = 0; idx < sampleStudents.length; idx++) {
    const s = sampleStudents[idx];
    const res = insertUser.run(
      s.userId,
      hashPassword(s.pass),
      encryptCredential(s.pass),
      'student',
      s.name,
      s.cls,
      s.fee,
      s.remDay
    );
    const sid = Number(res.lastInsertRowid);
    studentIds.push({ id: sid, ...s });

    // Previous month paid for all sample students
    insertFee.run(sid, prevMonthKey, s.fee, 'paid', new Date(today.getFullYear(), today.getMonth() - 1, 12).toISOString());

    // Current month status
    if (s.paidThisMonth) {
      insertFee.run(sid, currentMonthKey, s.fee, 'paid', today.toISOString());
    } else {
      insertFee.run(sid, currentMonthKey, s.fee, 'unpaid', null);
    }

    // Seed attendance for previous month + current month up to today
    const seedMonthAttendance = (year, month, maxDay) => {
      const daysInMonth = new Date(year, month + 1, 0).getDate();
      const limit = Math.min(daysInMonth, maxDay);
      for (let d = 1; d <= limit; d++) {
        const dt = new Date(year, month, d);
        const dow = dt.getDay(); // 0 = Sunday
        const dateStr = formatDate(dt);
        let status = 'present';
        if (dow === 0 || d === 15) {
          status = 'holiday'; // Sunday or 15th = Official class holiday (yellow)
        } else if ((d + idx * 3) % 11 === 0) {
          status = 'absent'; // Occasional absent day (red)
        }
        insertAtt.run(sid, dateStr, status, teacherId);
      }
    };

    seedMonthAttendance(prevMonthDate.getFullYear(), prevMonthDate.getMonth(), 31);
    seedMonthAttendance(today.getFullYear(), today.getMonth(), today.getDate());
  }

  // Sample holiday requests
  const tomorrow = new Date(today);
  tomorrow.setDate(today.getDate() + 2);
  const yesterday = new Date(today);
  yesterday.setDate(today.getDate() - 3);

  const insertHoliday = db.prepare(`
    INSERT INTO holiday_requests (student_id, holiday_date, reason, status, teacher_note, decided_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  insertHoliday.run(
    studentIds[0].id,
    formatDate(tomorrow),
    'Family wedding ceremony out of town. Will cover all class notes upon return.',
    'pending',
    '',
    null
  );
  insertHoliday.run(
    studentIds[2].id,
    formatDate(yesterday),
    'Inter-school science olympiad representation.',
    'approved',
    'Approved. Best of luck for the Olympiad!',
    yesterday.toISOString()
  );

  // Sample class-targeted messages
  const insertMsg = db.prepare(`
    INSERT INTO messages (sender_id, target_type, target_class, title, body)
    VALUES (?, ?, ?, ?, ?)
  `);
  insertMsg.run(
    teacherId,
    'class',
    9,
    'Class 9th: Physics & Geometry Mastery Workshop',
    'Dear Class 9th scholars, please bring your geometry compass box and Motion chapter workbook for tomorrow’s extended problem-solving studio.'
  );
  insertMsg.run(
    teacherId,
    'class',
    10,
    'Class 10th: Board Mock Paper Review',
    'Class 10th mock paper solutions are ready for review. Stay back 30 minutes after regular session for personalized feedback.'
  );
  insertMsg.run(
    teacherId,
    'all',
    null,
    'Welcome to the SR Class Luxury Study Platform',
    'Track your daily attendance calendar, monthly fee reminders, holiday permissions, and class announcements all in one sanctuary.'
  );

  // Sample study session for Arjun
  db.prepare(`
    INSERT INTO study_sessions (student_id, subject, minutes)
    VALUES (?, ?, ?), (?, ?, ?)
  `).run(studentIds[0].id, 'Mathematics — Polynomials', 45, studentIds[0].id, 'Physics — Laws of Motion', 30);
}
