import mongoose from 'mongoose';

const saturdayTestMarkSchema = new mongoose.Schema(
  {
    student_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },
    test_date: {
      type: String,
      required: true,
    },
    subject: {
      type: String,
      required: true,
      default: 'Saturday Weekly Test',
      trim: true,
    },
    marks_obtained: {
      type: Number,
      required: true,
      min: 0,
    },
    max_marks: {
      type: Number,
      required: true,
      default: 100,
    },
    remarks: {
      type: String,
      default: '',
    },
  },
  {
    timestamps: { createdAt: false, updatedAt: 'updated_at' },
  }
);

saturdayTestMarkSchema.index({ student_id: 1, test_date: 1, subject: 1 }, { unique: true });

export const SaturdayTestMark =
  mongoose.models.SaturdayTestMark ||
  mongoose.model('SaturdayTestMark', saturdayTestMarkSchema);
