const router = require('express').Router();
const ctrl = require('../controllers/dashboardController');
const requireAuth = require('../middleware/auth');

router.use(requireAuth);
router.get('/stats', ctrl.stats);
router.get('/alerts', ctrl.alerts);
router.get('/activity', ctrl.activity);

module.exports = router;
