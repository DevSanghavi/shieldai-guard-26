const router = require('express').Router();
const { body } = require('express-validator');
const ctrl = require('../controllers/authController');
const validate = require('../middleware/validate');
const requireAuth = require('../middleware/auth');
const { authLimiter } = require('../middleware/rateLimit');

router.post(
  '/register',
  authLimiter,
  body('name').isString().trim().isLength({ min: 2, max: 80 }),
  body('email').isEmail().normalizeEmail(),
  body('password').isString().isLength({ min: 8, max: 128 }),
  validate,
  ctrl.register
);

router.post(
  '/login',
  authLimiter,
  body('email').isEmail().normalizeEmail(),
  body('password').isString().notEmpty(),
  validate,
  ctrl.login
);

router.post('/forgot-password', authLimiter, body('email').isEmail(), validate, ctrl.forgotPassword);
router.post(
  '/reset-password',
  authLimiter,
  body('token').isString().notEmpty(),
  body('password').isString().isLength({ min: 8, max: 128 }),
  validate,
  ctrl.resetPassword
);
router.post('/logout', ctrl.logout);
router.get('/me', requireAuth, ctrl.me);

module.exports = router;
