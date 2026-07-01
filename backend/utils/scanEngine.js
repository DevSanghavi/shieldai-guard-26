/**
 * ScamShield rule-based detection engine.
 * Phase 1: stub returning a placeholder result.
 * Phase 2: full rule set (urgency, OTP, money, investment, lottery, job,
 * courier, fake bank, fake UPI, impersonation, suspicious links,
 * typosquatting) with weighted scoring 0-100.
 */
module.exports = function analyze(_input) {
  return {
    threatScore: 0,
    threatLevel: 'safe',
    reasons: [],
    recommendation: 'Analysis engine will be enabled in Phase 2.',
    tags: [],
  };
};
