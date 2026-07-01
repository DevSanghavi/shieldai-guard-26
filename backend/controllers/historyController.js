// History reuses the scan controller's list/remove/export logic.
const scanCtrl = require('./scanController');

exports.list = scanCtrl.list;
exports.remove = scanCtrl.remove;
exports.exportCsv = scanCtrl.exportCsv;
