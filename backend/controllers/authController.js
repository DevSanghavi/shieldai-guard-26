// Phase 1 stubs. Phase 2 implements bcrypt + JWT + reset flow.
exports.register = (_req, res) => res.status(501).json({ message: 'register: wired in Phase 2' });
exports.login = (_req, res) => res.status(501).json({ message: 'login: wired in Phase 2' });
exports.logout = (_req, res) => res.json({ ok: true });
exports.forgotPassword = (_req, res) =>
  res.status(501).json({ message: 'forgotPassword: wired in Phase 2' });
exports.resetPassword = (_req, res) =>
  res.status(501).json({ message: 'resetPassword: wired in Phase 2' });
exports.me = (req, res) => res.json({ user: req.user || null });
