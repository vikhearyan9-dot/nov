import mongoose from 'mongoose';

const studySessionSchema = new mongoose.Schema({
  student_id: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true,
  },
  subject: {
    type: String,
    required: true,
    trim: true,
  },
  minutes: {
    type: Number,
    required: true,
    min: 1,
  },
  completed_at: {
    type: Date,
    default: Date.now,
  },
});

export const StudySession =
  mongoose.models.StudySession || mongoose.model('StudySession', studySessionSchema);
