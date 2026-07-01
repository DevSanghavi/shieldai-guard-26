exports.get = (req, res) => res.json({ user: req.user || null });
exports.update = (_req, res) => res.status(501).json({ message: 'profile.update: wired in Phase 2' });
