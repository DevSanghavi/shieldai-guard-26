const Scan = require('../models/Scan');
const ActivityLog = require('../models/ActivityLog');
const Notification = require('../models/Notification');

exports.stats = async (req, res, next) => {
  try {
    const userId = req.user._id;
    const agg = await Scan.aggregate([
      { $match: { user: userId } },
      {
        $group: {
          _id: null,
          totalScans: { $sum: 1 },
          safe: { $sum: { $cond: [{ $eq: ['$threatLevel', 'safe'] }, 1, 0] } },
          suspicious: { $sum: { $cond: [{ $eq: ['$threatLevel', 'suspicious'] }, 1, 0] } },
          danger: { $sum: { $cond: [{ $eq: ['$threatLevel', 'danger'] }, 1, 0] } },
          avgScore: { $avg: '$threatScore' },
        },
      },
    ]);
    const s = agg[0] || { totalScans: 0, safe: 0, suspicious: 0, danger: 0, avgScore: 0 };
    res.json({
      totalScans: s.totalScans,
      safe: s.safe,
      suspicious: s.suspicious,
      danger: s.danger,
      riskScore: Math.round(s.avgScore || 0),
    });
  } catch (err) {
    next(err);
  }
};

exports.alerts = async (req, res, next) => {
  try {
    const items = await Notification.find({ user: req.user._id }).sort({ createdAt: -1 }).limit(10).lean();
    const alerts = items.map((n) => ({ title: n.title, level: n.level, createdAt: n.createdAt }));
    res.json({ alerts });
  } catch (err) {
    next(err);
  }
};

exports.activity = async (req, res, next) => {
  try {
    const items = await ActivityLog.find({ user: req.user._id }).sort({ createdAt: -1 }).limit(20).lean();
    res.json({ activity: items.map((a) => ({ action: a.action, meta: a.meta, createdAt: a.createdAt })) });
  } catch (err) {
    next(err);
  }
};
