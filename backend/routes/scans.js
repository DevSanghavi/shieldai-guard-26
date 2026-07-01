const router = require('express').Router();
const { body } = require('express-validator');
const ctrl = require('../controllers/scanController');
const requireAuth = require('../middleware/auth');
const validate = require('../middleware/validate');
const { scanLimiter } = require('../middleware/rateLimit');

router.use(requireAuth);

router.post(
  '/',
  scanLimiter,
  body('inputType').isIn(['text', 'email', 'url', 'phone', 'sms', 'whatsapp']),
  body('content').isString().isLength({ min: 1, max: 10000 }),
  validate,
  ctrl.create
);

router.get('/', ctrl.list);
router.get('/export', ctrl.exportCsv);
router.get('/:id', ctrl.getOne);
router.delete('/:id', ctrl.remove);

module.exports = router;
