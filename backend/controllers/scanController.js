exports.create = (_req, res) => res.status(501).json({ message: 'scan.create: wired in Phase 2' });
exports.list = (_req, res) => res.json({ items: [], total: 0 });
exports.getOne = (_req, res) => res.status(404).json({ message: 'not found' });
exports.remove = (_req, res) => res.json({ ok: true });
exports.exportCsv = (_req, res) => res.type('text/csv').send('id,createdAt,inputType,threatLevel,threatScore\n');
