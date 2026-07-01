/**
 * ScamShield rule-based detection engine.
 * Input: { inputType: 'text'|'email'|'url'|'phone'|'sms'|'whatsapp', content: string }
 * Output: { threatScore (0-100), threatLevel, reasons[], recommendation, tags[] }
 */

const RULES = [
  {
    code: 'urgency',
    label: 'Creates false urgency / pressure tactics',
    weight: 12,
    tag: 'urgency',
    patterns: [
      /\b(act\s+now|immediately|right\s+away|final\s+notice|urgent|last\s+chance)\b/i,
      /\b(within\s+)?(24|48)\s*hours?\b/i,
      /\b(expire[sd]?|expiring)\s+(today|soon|in)\b/i,
    ],
  },
  {
    code: 'otp_credentials',
    label: 'Requests OTP / password / card details',
    weight: 20,
    tag: 'credential-theft',
    patterns: [
      /\b(otp|one[-\s]?time\s+password)\b/i,
      /\b(cvv|cvc|pin\s*number|card\s*number)\b/i,
      /\b(share|send|provide|enter)\s+(your\s+)?(password|otp|pin)\b/i,
      /\bverify\s+(your\s+)?(account|identity|card)\b/i,
    ],
  },
  {
    code: 'money_lure',
    label: 'Promises prizes, refunds, or cashback',
    weight: 15,
    tag: 'money-lure',
    patterns: [
      /\b(you(\'| ha)?ve\s+won|winner|congratulations)\b/i,
      /\b(lottery|prize|jackpot|lucky\s+draw)\b/i,
      /\b(cash\s*back|refund\s+pending|claim\s+your\s+reward)\b/i,
      /\bgift\s*card\b/i,
    ],
  },
  {
    code: 'investment_scam',
    label: 'Unrealistic investment / crypto returns',
    weight: 18,
    tag: 'investment',
    patterns: [
      /\bguaranteed\s+returns?\b/i,
      /\b(double|triple)\s+your\s+(money|investment)\b/i,
      /\b(crypto|bitcoin|forex)\s+(opportunity|signals?|tips?)\b/i,
      /\brisk[-\s]?free\s+investment\b/i,
    ],
  },
  {
    code: 'job_scam',
    label: 'Suspicious job / earnings offer',
    weight: 10,
    tag: 'job-scam',
    patterns: [
      /\bwork\s+from\s+home\b.*\b(earn|salary|income)\b/i,
      /\bearn\s+(₹|rs\.?|inr|usd|\$)?\s*\d{3,}\s*(per|\/)\s*(day|hour)\b/i,
      /\bno\s+(experience|skills?)\s+required\b/i,
      /\bpart[-\s]?time\s+job\b.*\b(daily\s+payment|instant)\b/i,
    ],
  },
  {
    code: 'courier_scam',
    label: 'Fake courier / delivery notice',
    weight: 12,
    tag: 'courier',
    patterns: [
      /\b(delivery\s+(failed|attempt|pending)|package\s+(held|stuck))\b/i,
      /\b(customs|shipping)\s+fee\b/i,
      /\b(reschedule|confirm)\s+(your\s+)?delivery\b/i,
      /\b(fedex|dhl|ups|indiapost|bluedart)\b.*\b(pay|fee|confirm)\b/i,
    ],
  },
  {
    code: 'fake_bank_upi',
    label: 'Fake bank / UPI / KYC notice',
    weight: 18,
    tag: 'banking',
    patterns: [
      /\bkyc\s+(update|pending|expire|verification)\b/i,
      /\baccount\s+(blocked|suspended|frozen|deactivated)\b/i,
      /\bupi\s+(expire|blocked|verification)\b/i,
      /\b(update|verify)\s+(your\s+)?pan\b/i,
    ],
  },
  {
    code: 'impersonation',
    label: 'Impersonates authority / institution',
    weight: 10,
    tag: 'impersonation',
    patterns: [
      /\b(your\s+bank|income\s+tax|it\s+department|police|cbi|rbi)\b/i,
      /\b(government|govt|ministry)\s+of\b/i,
      /\bofficial\s+notice\b/i,
    ],
  },
];

const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'goo.gl', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly'];
const RISKY_TLDS = ['.zip', '.top', '.xyz', '.click', '.country', '.gq', '.tk', '.ml', '.cf', '.work', '.rest'];
const TYPOSQUATS = [
  { rx: /paypa1|paypa\W*l|payp[a4]l\.[^\s]{0,20}\.(com|net)/i, brand: 'PayPal' },
  { rx: /arnaz[o0]n|amaz[o0]n[-.][a-z]{2,}\.(com|net)/i, brand: 'Amazon' },
  { rx: /g[o0]{2}gle|googlle|gooogle/i, brand: 'Google' },
  { rx: /faceb[o0]{2}k|facebo0k/i, brand: 'Facebook' },
  { rx: /netfl1x|netfliix/i, brand: 'Netflix' },
  { rx: /microsft|micr0soft/i, brand: 'Microsoft' },
  { rx: /wh[a4]ts[a4]pp[-.][a-z]{2,}/i, brand: 'WhatsApp' },
];

function extractUrls(text) {
  const rx = /\b((?:https?:\/\/|www\.)[^\s<>"']+)/gi;
  return text.match(rx) || [];
}

function analyzeUrl(url, reasons, tags) {
  let hit = 0;
  const lower = url.toLowerCase();

  if (SHORTENERS.some((s) => lower.includes(s))) {
    reasons.push({ code: 'link_shortener', label: `URL shortener detected (${url})`, weight: 15 });
    tags.push('shortener');
    hit += 15;
  }
  if (/https?:\/\/\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/|$)/.test(url)) {
    reasons.push({ code: 'link_ip', label: `Raw IP address used instead of domain`, weight: 20 });
    tags.push('ip-url');
    hit += 20;
  }
  if (/xn--/i.test(url)) {
    reasons.push({ code: 'link_punycode', label: `Punycode domain (possible homograph attack)`, weight: 20 });
    tags.push('punycode');
    hit += 20;
  }
  const host = url.replace(/^https?:\/\//i, '').split('/')[0];
  const dots = (host.match(/\./g) || []).length;
  if (dots >= 4) {
    reasons.push({ code: 'link_subdomains', label: `Excessive subdomains in ${host}`, weight: 10 });
    tags.push('deep-subdomain');
    hit += 10;
  }
  const tld = '.' + host.split('.').pop().toLowerCase();
  if (RISKY_TLDS.includes(tld)) {
    reasons.push({ code: 'link_tld', label: `Risky top-level domain (${tld})`, weight: 12 });
    tags.push('risky-tld');
    hit += 12;
  }
  for (const t of TYPOSQUATS) {
    if (t.rx.test(url)) {
      reasons.push({ code: 'typosquat', label: `Possible ${t.brand} typosquat in URL`, weight: 20 });
      tags.push('typosquat');
      hit += 20;
      break;
    }
  }
  return hit;
}

function analyzePhone(content, reasons, tags) {
  let hit = 0;
  const digits = content.replace(/\D/g, '');
  if (!digits) return 0;

  if (digits.length < 6) {
    reasons.push({ code: 'phone_short', label: 'Short-code number (often premium/scam)', weight: 15 });
    tags.push('short-code');
    hit += 15;
  }
  if (/^(?:\+?234|\+?233|\+?225)/.test(content)) {
    reasons.push({ code: 'phone_high_risk_cc', label: 'Country code frequently used in scam campaigns', weight: 15 });
    tags.push('high-risk-cc');
    hit += 15;
  }
  if (/^\+?1?(900|976)/.test(digits)) {
    reasons.push({ code: 'phone_premium', label: 'Premium-rate prefix (900/976)', weight: 18 });
    tags.push('premium');
    hit += 18;
  }
  if (digits.length > 15) {
    reasons.push({ code: 'phone_malformed', label: 'Malformed phone number (too many digits)', weight: 8 });
    hit += 8;
  }
  return hit;
}

function analyzeEmail(content, reasons, tags) {
  let hit = 0;
  const m = content.match(/([\w.+-]+)@([\w.-]+\.[a-z]{2,})/i);
  if (!m) return 0;
  const domain = m[2].toLowerCase();
  const freemail = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'proton.me', 'protonmail.com'];
  const bankish = /\b(bank|paypal|hdfc|icici|sbi|axis|visa|mastercard|amex|revolut)\b/i;

  if (freemail.includes(domain) && bankish.test(content)) {
    reasons.push({
      code: 'email_freemail_bank',
      label: `Bank/finance content sent from freemail address (${domain})`,
      weight: 15,
    });
    tags.push('freemail-bank');
    hit += 15;
  }
  // Display-name vs domain mismatch: "PayPal Support <foo@random.xyz>"
  const disp = content.match(/([A-Za-z][A-Za-z0-9 .&-]{2,40})\s*<[^>]+@([\w.-]+)>/);
  if (disp) {
    const name = disp[1].toLowerCase();
    const d = disp[2].toLowerCase();
    const brands = ['paypal', 'amazon', 'google', 'apple', 'microsoft', 'facebook', 'netflix'];
    if (brands.some((b) => name.includes(b) && !d.includes(b))) {
      reasons.push({ code: 'email_display_mismatch', label: 'Display name impersonates a brand not matching the domain', weight: 18 });
      tags.push('display-mismatch');
      hit += 18;
    }
  }
  return hit;
}

function levelFor(score) {
  if (score >= 70) return 'danger';
  if (score >= 30) return 'suspicious';
  return 'safe';
}

function recommendationFor(level) {
  if (level === 'danger') {
    return 'High risk. Do NOT click links, reply, share OTPs, or make payments. Block the sender and report it to your bank / cybercrime portal.';
  }
  if (level === 'suspicious') {
    return 'Treat with caution. Verify the sender via a trusted channel, do not share personal information, and avoid clicking unknown links.';
  }
  return 'No strong scam indicators detected. Stay alert — never share OTPs, passwords, or card details with anyone.';
}

module.exports = function analyze(input) {
  const { inputType = 'text', content = '' } = input || {};
  const reasons = [];
  const tags = [];
  let score = 0;

  const text = String(content);

  for (const rule of RULES) {
    if (rule.patterns.some((rx) => rx.test(text))) {
      reasons.push({ code: rule.code, label: rule.label, weight: rule.weight });
      tags.push(rule.tag);
      score += rule.weight;
    }
  }

  // Typosquat inside plain text too
  for (const t of TYPOSQUATS) {
    if (t.rx.test(text) && !tags.includes('typosquat')) {
      reasons.push({ code: 'typosquat_text', label: `Possible ${t.brand} typosquat in content`, weight: 20 });
      tags.push('typosquat');
      score += 20;
      break;
    }
  }

  // URL analysis
  const urls = inputType === 'url' ? [text.trim()] : extractUrls(text);
  const seen = new Set();
  for (const u of urls) {
    if (seen.has(u)) continue;
    seen.add(u);
    score += analyzeUrl(u, reasons, tags);
  }

  if (inputType === 'phone') score += analyzePhone(text, reasons, tags);
  if (inputType === 'email') score += analyzeEmail(text, reasons, tags);

  score = Math.max(0, Math.min(100, Math.round(score)));
  const threatLevel = levelFor(score);

  return {
    threatScore: score,
    threatLevel,
    reasons,
    recommendation: recommendationFor(threatLevel),
    tags: Array.from(new Set(tags)),
  };
};
