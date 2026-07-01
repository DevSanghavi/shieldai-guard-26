exports.stats = (_req, res) =>
  res.json({ totalScans: 0, safe: 0, suspicious: 0, danger: 0, riskScore: 0 });
exports.alerts = (_req, res) => res.json({ alerts: [] });
exports.activity = (_req, res) => res.json({ activity: [] });
