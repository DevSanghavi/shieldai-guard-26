const rateLimit = require('express-rate-limit');

const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { message: 'Too many auth attempts. Try again later.' },
});

const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  message: { message: 'Slow down — scan limit reached.' },
});

module.exports = { generalLimiter, authLimiter, scanLimiter };
