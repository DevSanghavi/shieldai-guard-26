const router = require('express').Router();
const ctrl = require('../controllers/historyController');
const requireAuth = require('../middleware/auth');

router.use(requireAuth);
router.get('/', ctrl.list);
router.delete('/:id', ctrl.remove);

module.exports = router;
