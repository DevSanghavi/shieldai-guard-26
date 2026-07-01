const ActivityLog = require('../models/ActivityLog');

async function log(req, action, meta = {}) {
  try {
    const userId = req && req.user ? req.user._id || req.user.id : undefined;
    await ActivityLog.create({
      user: userId,
      action,
      meta,
      ip: req && (req.ip || (req.headers && req.headers['x-forwarded-for'])),
      userAgent: req && req.headers && req.headers['user-agent'],
    });
  } catch (err) {
    // Never let activity logging crash a request.
    console.error('activity.log failed:', err.message);
  }
}

module.exports = { log };
