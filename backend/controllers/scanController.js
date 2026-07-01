const Scan = require('../models/Scan');
const analyze = require('../utils/scanEngine');
const { log } = require('../utils/activity');

exports.create = async (req, res, next) => {
  try {
    const { inputType, content } = req.body;
    const result = analyze({ inputType, content });
    const scan = await Scan.create({
      user: req.user._id,
      inputType,
      content,
      threatScore: result.threatScore,
      threatLevel: result.threatLevel,
      reasons: result.reasons,
      recommendation: result.recommendation,
      tags: result.tags,
    });
    await log(req, 'scan_created', { scanId: scan._id, level: scan.threatLevel, score: scan.threatScore });
    res.status(201).json(scan);
  } catch (err) {
    next(err);
  }
};

function buildQuery(req) {
  const q = { user: req.user._id };
  const { q: search, level, type } = req.query;
  if (level && ['safe', 'suspicious', 'danger'].includes(level)) q.threatLevel = level;
  if (type) q.inputType = type;
  if (search) {
    const escaped = String(search).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    q.content = { $regex: escaped, $options: 'i' };
  }
  return q;
}

exports.list = async (req, res, next) => {
  try {
    const query = buildQuery(req);
    const limit = Math.min(parseInt(req.query.limit, 10) || 25, 100);
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const [items, total] = await Promise.all([
      Scan.find(query).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).lean(),
      Scan.countDocuments(query),
    ]);
    res.json({ items, total, page, limit });
  } catch (err) {
    next(err);
  }
};

exports.getOne = async (req, res, next) => {
  try {
    const scan = await Scan.findOne({ _id: req.params.id, user: req.user._id }).lean();
    if (!scan) return res.status(404).json({ message: 'Scan not found' });
    res.json(scan);
  } catch (err) {
    next(err);
  }
};

exports.remove = async (req, res, next) => {
  try {
    const r = await Scan.deleteOne({ _id: req.params.id, user: req.user._id });
    if (!r.deletedCount) return res.status(404).json({ message: 'Scan not found' });
    await log(req, 'scan_deleted', { scanId: req.params.id });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
};

function csvEscape(v) {
  if (v == null) return '';
  const s = String(v).replace(/"/g, '""').replace(/\r?\n/g, ' ');
  return `"${s}"`;
}

exports.exportCsv = async (req, res, next) => {
  try {
    const items = await Scan.find({ user: req.user._id }).sort({ createdAt: -1 }).lean();
    const rows = ['id,createdAt,inputType,threatLevel,threatScore,content'];
    for (const s of items) {
      rows.push([
        s._id,
        new Date(s.createdAt).toISOString(),
        s.inputType,
        s.threatLevel,
        s.threatScore,
        csvEscape(s.content),
      ].join(','));
    }
    await log(req, 'scans_exported', { count: items.length });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="scamshield-scans.csv"');
    res.send(rows.join('\n'));
  } catch (err) {
    next(err);
  }
};
