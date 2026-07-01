const mongoose = require('mongoose');

const ReportSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    scan: { type: mongoose.Schema.Types.ObjectId, ref: 'Scan' },
    category: { type: String, required: true },
    description: { type: String, required: true, maxlength: 2000 },
    status: { type: String, enum: ['open', 'reviewing', 'closed'], default: 'open' },
  },
  { timestamps: true }
);

module.exports = mongoose.model('Report', ReportSchema);
