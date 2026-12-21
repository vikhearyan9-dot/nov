import mongoose from 'mongoose';

const feePaymentSchema = new mongoose.Schema(
  {
    student_id: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },
    month_key: {
      type: String,
      required: true,
    },
    amount: {
      type: Number,
      required: true,
      min: 0,
    },
    status: {
      type: String,
      required: true,
      enum: ['paid', 'unpaid'],
      default: 'unpaid',
    },
    paid_at: {
      type: String,
      default: null,
    },
  },
  {
    timestamps: { createdAt: false, updatedAt: 'updated_at' },
  }
);

feePaymentSchema.index({ student_id: 1, month_key: 1 }, { unique: true });

export const FeePayment =
  mongoose.models.FeePayment || mongoose.model('FeePayment', feePaymentSchema);
