const jwt = require('jsonwebtoken');

function signToken(user) {
  return jwt.sign(
    { sub: user._id.toString(), email: user.email, role: user.role || 'user' },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
  );
}

function sanitizeUser(user) {
  if (!user) return null;
  const o = typeof user.toObject === 'function' ? user.toObject() : { ...user };
  delete o.passwordHash;
  delete o.resetToken;
  delete o.resetTokenExpires;
  delete o.__v;
  return o;
}

module.exports = { signToken, sanitizeUser };
