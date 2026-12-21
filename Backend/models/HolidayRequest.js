import mongoose from 'mongoose';

const holidayRequestSchema = new mongoose.Schema(
  {
    student_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },
    holiday_date: {
      type: String,
      required: true,
    },
    reason: {
      type: String,
      required: true,
      trim: true,
    },
    status: {
      type: String,
      required: true,
      enum: ['pending', 'approved', 'denied'],
      default: 'pending',
    },
    teacher_note: {
      type: String,
      default: '',
    },
    decided_at: {
      type: String,
      default: null,
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: false },
  }
);

export const HolidayRequest =
  mongoose.models.HolidayRequest || mongoose.model('HolidayRequest', holidayRequestSchema);
