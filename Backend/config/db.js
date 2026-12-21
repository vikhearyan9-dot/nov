import mongoose from 'mongoose';
import { hashPassword, encryptCredential } from '../utils/crypto.js';
import { User } from '../models/User.js';
import { FeePayment } from '../models/FeePayment.js';
import { Attendance } from '../models/Attendance.js';
import { HolidayRequest } from '../models/HolidayRequest.js';
import { Message } from '../models/Message.js';
import { StudySession } from '../models/StudySession.js';

const cached = globalThis.__srClassMongoCache || {
  conn: null,
  promise: null,
  seeded: false,
  seedPromise: null,
};
globalThis.__srClassMongoCache = cached;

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

async function seedInitialData() {
  if (cached.seeded) return;
  if (cached.seedPromise) return cached.seedPromise;

  cached.seedPromise = (async () => {
    const existingCount = await User.countDocuments();
    if (existingCount > 0) {
      cached.seeded = true;
      return;
    }

    const defaultTeacherId = (process.env.DEFAULT_TEACHER_ID || 'teacher01').trim();
    const defaultTeacherPass = process.env.DEFAULT_TEACHER_PASSWORD || 'madam';

    const teacher = await User.create({
      user_id: defaultTeacherId,
      user_id_lower: defaultTeacherId.toLowerCase(),
      password_hash: hashPassword(defaultTeacherPass),
      password_enc: encryptCredential(defaultTeacherPass),
      role: 'teacher',
      name: 'SR Class Admin',
      class_level: null,
      monthly_fee: 0,
      fee_reminder_day: 1,
    });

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

    const createdStudents = [];
    const feeDocs = [];
    const attendanceDocs = [];

    for (let idx = 0; idx < sampleStudents.length; idx++) {
      const s = sampleStudents[idx];
      const stu = await User.create({
        user_id: s.userId,
        user_id_lower: s.userId.toLowerCase(),
        password_hash: hashPassword(s.pass),
        password_enc: encryptCredential(s.pass),
        role: 'student',
        name: s.name,
        class_level: s.cls,
        monthly_fee: s.fee,
        fee_reminder_day: s.remDay,
      });
      createdStudents.push(stu);

      feeDocs.push({
        student_id: stu._id,
        month_key: prevMonthKey,
        amount: s.fee,
        status: 'paid',
        paid_at: new Date(today.getFullYear(), today.getMonth() - 1, 12).toISOString(),
      });

      feeDocs.push({
        student_id: stu._id,
        month_key: currentMonthKey,
        amount: s.fee,
        status: s.paidThisMonth ? 'paid' : 'unpaid',
        paid_at: s.paidThisMonth ? today.toISOString() : null,
      });

      const queueMonthAttendance = (year, month, maxDay) => {
        const daysInMonth = new Date(year, month + 1, 0).getDate();
        const limit = Math.min(daysInMonth, maxDay);
        for (let d = 1; d <= limit; d++) {
          const dt = new Date(year, month, d);
          const dow = dt.getDay();
          const dateStr = formatDate(dt);
          let status = 'present';
          if (dow === 0 || d === 15) {
            status = 'holiday';
          } else if ((d + idx * 3) % 11 === 0) {
            status = 'absent';
          }
          attendanceDocs.push({
            student_id: stu._id,
            date: dateStr,
            status,
            marked_by: teacher._id,
          });
        }
      };

      queueMonthAttendance(prevMonthDate.getFullYear(), prevMonthDate.getMonth(), 31);
      queueMonthAttendance(today.getFullYear(), today.getMonth(), today.getDate());
    }

    if (feeDocs.length > 0) {
      await FeePayment.insertMany(feeDocs, { ordered: false }).catch((err) => {
        if (err?.code !== 11000) {
          console.error('Seed fee insert error:', err.message);
        }
      });
    }
    if (attendanceDocs.length > 0) {
      await Attendance.insertMany(attendanceDocs, { ordered: false }).catch((err) => {
        if (err?.code !== 11000) {
          console.error('Seed attendance insert error:', err.message);
        }
      });
    }

    const tomorrow = new Date(today);
    tomorrow.setDate(today.getDate() + 2);
    const yesterday = new Date(today);
    yesterday.setDate(today.getDate() - 3);

    await HolidayRequest.insertMany([
      {
        student_id: createdStudents[0]._id,
        holiday_date: formatDate(tomorrow),
        reason: 'Family wedding ceremony out of town. Will cover all class notes upon return.',
        status: 'pending',
        teacher_note: '',
        decided_at: null,
      },
      {
        student_id: createdStudents[2]._id,
        holiday_date: formatDate(yesterday),
        reason: 'Inter-school science olympiad representation.',
        status: 'approved',
        teacher_note: 'Approved. Best of luck for the Olympiad!',
        decided_at: yesterday.toISOString(),
      },
    ]);

    await Message.insertMany([
      {
        sender_id: teacher._id,
        target_type: 'class',
        target_class: 9,
        title: 'Class 9th: Physics & Geometry Mastery Workshop',
        body: 'Dear Class 9th scholars, please bring your geometry compass box and Motion chapter workbook for tomorrow’s extended problem-solving studio.',
      },
      {
        sender_id: teacher._id,
        target_type: 'class',
        target_class: 10,
        title: 'Class 10th: Board Mock Paper Review',
        body: 'Class 10th mock paper solutions are ready for review. Stay back 30 minutes after regular session for personalized feedback.',
      },
      {
        sender_id: teacher._id,
        target_type: 'all',
        target_class: null,
        title: 'Welcome to the SR Class Luxury Study Platform',
        body: 'Track your daily attendance calendar, monthly fee reminders, holiday permissions, and class announcements all in one sanctuary.',
      },
    ]);

    await StudySession.insertMany([
      {
        student_id: createdStudents[0]._id,
        subject: 'Mathematics — Polynomials',
        minutes: 45,
      },
      {
        student_id: createdStudents[0]._id,
        subject: 'Physics — Laws of Motion',
        minutes: 30,
      },
    ]);

    cached.seeded = true;
  })().finally(() => {
    cached.seedPromise = null;
  });

  return cached.seedPromise;
}

export async function connectDB() {
  if (cached.conn && mongoose.connection.readyState === 1) {
    return cached.conn;
  }

  if (mongoose.connection.readyState !== 1) {
    cached.conn = null;
  }

  const mongoUri = (
    process.env.MONGODB_URI ||
    process.env.MONGO_URI ||
    process.env.MONGO_URL ||
    ''
  ).trim();
  if (!mongoUri) {
    const err = new Error(
      'MongoDB connection URI not set (expected MONGODB_URI).'
    );
    console.error('MongoDB connection error:', err.message);
    throw err;
  }

  if (!cached.promise) {
    cached.promise = mongoose
      .connect(mongoUri, {
        serverSelectionTimeoutMS: 15000,
      })
      .then((mongooseInstance) => {
        const dbName = mongooseInstance.connection?.name || 'default';
        console.log(`MongoDB connected (database: ${dbName})`);
        return mongooseInstance;
      })
      .catch((err) => {
        console.error('MongoDB connection error:', err.message);
        throw err;
      })
      .finally(() => {
        cached.promise = null;
      });
  }

  cached.conn = await cached.promise;
  await seedInitialData();
  return cached.conn;
}
