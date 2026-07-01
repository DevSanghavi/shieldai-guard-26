const router = require('express').Router();
const { body } = require('express-validator');
const ctrl = require('../controllers/profileController');
const requireAuth = require('../middleware/auth');
const validate = require('../middleware/validate');

router.use(requireAuth);
router.get('/', ctrl.get);
router.patch(
  '/',
  body('name').optional().isString().isLength({ min: 2, max: 80 }),
  body('avatarUrl').optional().isString().isLength({ max: 500 }),
  validate,
  ctrl.update
);

module.exports = router;
