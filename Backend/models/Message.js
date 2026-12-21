import mongoose from 'mongoose';

const messageSchema = new mongoose.Schema(
  {
    sender_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },
    target_type: {
      type: String,
      required: true,
      enum: ['all', 'class', 'student'],
    },
    target_class: {
      type: Number,
      default: null,
      min: 1,
      max: 12,
    },
    target_student_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    title: {
      type: String,
      required: true,
      trim: true,
    },
    body: {
      type: String,
      required: true,
      trim: true,
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: false },
  }
);

export const Message =
  mongoose.models.Message || mongoose.model('Message', messageSchema);
