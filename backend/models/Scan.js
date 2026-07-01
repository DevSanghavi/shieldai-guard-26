const mongoose = require('mongoose');

const ScanSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    inputType: {
      type: String,
      enum: ['text', 'email', 'url', 'phone', 'sms', 'whatsapp'],
      required: true,
    },
    content: { type: String, required: true, maxlength: 10000 },
    threatScore: { type: Number, min: 0, max: 100, default: 0 },
    threatLevel: { type: String, enum: ['safe', 'suspicious', 'danger'], default: 'safe', index: true },
    reasons: [{ code: String, label: String, weight: Number }],
    recommendation: { type: String, default: '' },
    tags: [{ type: String }],
  },
  { timestamps: true }
);

ScanSchema.index({ user: 1, createdAt: -1 });

module.exports = mongoose.model('Scan', ScanSchema);
