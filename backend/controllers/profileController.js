const User = require('../models/User');
const { sanitizeUser } = require('../utils/token');
const { log } = require('../utils/activity');

exports.get = async (req, res, next) => {
  try {
    const user = await User.findById(req.user._id).lean();
    if (!user) return res.status(404).json({ message: 'User not found' });
    res.json({ user: sanitizeUser(user) });
  } catch (err) {
    next(err);
  }
};

exports.update = async (req, res, next) => {
  try {
    const updates = {};
    if (typeof req.body.name === 'string') updates.name = req.body.name.trim();
    if (typeof req.body.avatarUrl === 'string') updates.avatarUrl = req.body.avatarUrl.trim();
    const user = await User.findByIdAndUpdate(req.user._id, updates, { new: true, runValidators: true });
    if (!user) return res.status(404).json({ message: 'User not found' });
    await log(req, 'profile_updated', { fields: Object.keys(updates) });
    res.json({ user: sanitizeUser(user) });
  } catch (err) {
    next(err);
  }
};
