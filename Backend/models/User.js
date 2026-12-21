import mongoose from 'mongoose';

const userSchema = new mongoose.Schema(
  {
    user_id: {
      type: String,
      required: true,
      trim: true,
    },
    user_id_lower: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
    },
    password_hash: {
      type: String,
      required: true,
    },
    password_enc: {
      type: String,
      default: '',
    },
    role: {
      type: String,
      required: true,
      enum: ['teacher', 'student'],
    },
    name: {
      type: String,
      required: true,
      trim: true,
    },
    class_level: {
      type: Number,
      default: null,
      min: 1,
      max: 12,
    },
    monthly_fee: {
      type: Number,
      required: true,
      default: 0,
      min: 0,
    },
    fee_reminder_day: {
      type: Number,
      required: true,
      default: 23,
      min: 1,
      max: 31,
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
  }
);

userSchema.pre('validate', function syncLowerUserId(next) {
  if (this.user_id) {
    this.user_id = this.user_id.trim();
    this.user_id_lower = this.user_id.toLowerCase();
  }
  next();
});

userSchema.index({ role: 1, class_level: 1, name: 1 });

export const User = mongoose.models.User || mongoose.model('User', userSchema);
