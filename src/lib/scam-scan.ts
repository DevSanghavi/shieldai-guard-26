export type ScanInputType = "text" | "url" | "phone";
export type ThreatLevel = "safe" | "suspicious" | "danger";

export interface ScanReason {
  code: string;
  label: string;
  weight: number;
}

export interface ScamScanResult {
  threatScore: number;
  threatLevel: ThreatLevel;
  reasons: ScanReason[];
  recommendation: string;
  tags: string[];
}

interface Rule {
  code: string;
  label: string;
  weight: number;
  tag: string;
  patterns: RegExp[];
}

const RULES: Rule[] = [
  {
    code: "urgency",
    label: "Creates false urgency or pressure",
    weight: 12,
    tag: "urgency",
    patterns: [
      /\b(act\s+now|immediately|right\s+away|final\s+notice|urgent|last\s+chance)\b/i,
      /\b(within\s+)?(24|48)\s*hours?\b/i,
      /\b(expire[sd]?|expiring)\s+(today|soon|in)\b/i,
    ],
  },
  {
    code: "otp_credentials",
    label: "Requests an OTP, password, or card details",
    weight: 20,
    tag: "credential-theft",
    patterns: [
      /\b(otp|one[-\s]?time\s+password)\b/i,
      /\b(cvv|cvc|pin\s*number|card\s*number)\b/i,
      /\b(share|send|provide|enter)\s+(your\s+)?(password|otp|pin)\b/i,
      /\bverify\s+(your\s+)?(account|identity|card)\b/i,
    ],
  },
  {
    code: "money_lure",
    label: "Promises a prize, refund, or cashback",
    weight: 15,
    tag: "money-lure",
    patterns: [
      /\b(you('| ha)?ve\s+won|winner|congratulations)\b/i,
      /\b(lottery|prize|jackpot|lucky\s+draw)\b/i,
      /\b(cash\s*back|refund\s+pending|claim\s+your\s+reward)\b/i,
      /\bgift\s*card\b/i,
    ],
  },
  {
    code: "investment_scam",
    label: "Promises unrealistic investment or crypto returns",
    weight: 18,
    tag: "investment",
    patterns: [
      /\bguaranteed\s+returns?\b/i,
      /\b(double|triple)\s+your\s+(money|investment)\b/i,
      /\b(crypto|bitcoin|forex)\s+(opportunity|signals?|tips?)\b/i,
      /\brisk[-\s]?free\s+investment\b/i,
    ],
  },
  {
    code: "job_scam",
    label: "Offers suspicious work or earnings",
    weight: 10,
    tag: "job-scam",
    patterns: [
      /\bwork\s+from\s+home\b.*\b(earn|salary|income)\b/i,
      /\bearn\s+(₹|rs\.?|inr|usd|\$)?\s*\d{3,}\s*(per|\/)\s*(day|hour)\b/i,
      /\bno\s+(experience|skills?)\s+required\b/i,
      /\bpart[-\s]?time\s+job\b.*\b(daily\s+payment|instant)\b/i,
    ],
  },
  {
    code: "courier_scam",
    label: "Contains a suspicious delivery notice",
    weight: 12,
    tag: "courier",
    patterns: [
      /\b(delivery\s+(failed|attempt|pending)|package\s+(held|stuck))\b/i,
      /\b(customs|shipping)\s+fee\b/i,
      /\b(reschedule|confirm)\s+(your\s+)?delivery\b/i,
      /\b(fedex|dhl|ups|indiapost|bluedart)\b.*\b(pay|fee|confirm)\b/i,
    ],
  },
  {
    code: "fake_bank_upi",
    label: "Contains a suspicious bank, UPI, or KYC notice",
    weight: 18,
    tag: "banking",
    patterns: [
      /\bkyc\s+(update|pending|expire|verification)\b/i,
      /\baccount\s+(blocked|suspended|frozen|deactivated)\b/i,
      /\bupi\s+(expire|blocked|verification)\b/i,
      /\b(update|verify)\s+(your\s+)?pan\b/i,
    ],
  },
  {
    code: "impersonation",
    label: "May impersonate an authority or institution",
    weight: 10,
    tag: "impersonation",
    patterns: [
      /\b(your\s+bank|income\s+tax|it\s+department|police|cbi|rbi)\b/i,
      /\b(government|govt|ministry)\s+of\b/i,
      /\bofficial\s+notice\b/i,
    ],
  },
];

const SHORTENERS = [
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "is.gd",
  "goo.gl",
  "ow.ly",
  "buff.ly",
  "rebrand.ly",
  "cutt.ly",
];
const RISKY_TLDS = [".zip", ".top", ".xyz", ".click", ".country", ".gq", ".tk", ".ml", ".cf", ".work", ".rest"];
const TYPOSQUATS = [
  { pattern: /paypa1|paypa\W*l|payp[a4]l\.[^\s]{0,20}\.(com|net)/i, brand: "PayPal" },
  { pattern: /arnaz[o0]n|amaz[o0]n[-.][a-z]{2,}\.(com|net)/i, brand: "Amazon" },
  { pattern: /g[o0]{2}gle|googlle|gooogle/i, brand: "Google" },
  { pattern: /faceb[o0]{2}k|facebo0k/i, brand: "Facebook" },
  { pattern: /netfl1x|netfliix/i, brand: "Netflix" },
  { pattern: /microsft|micr0soft/i, brand: "Microsoft" },
  { pattern: /wh[a4]ts[a4]pp[-.][a-z]{2,}/i, brand: "WhatsApp" },
];

function extractUrls(text: string): string[] {
  return text.match(/\b((?:https?:\/\/|www\.)[^\s<>"']+)/gi) ?? [];
}

function analyzeUrl(url: string, reasons: ScanReason[], tags: string[]): number {
  let score = 0;
  const lower = url.toLowerCase();

  if (SHORTENERS.some((shortener) => lower.includes(shortener))) {
    reasons.push({ code: "link_shortener", label: `URL shortener detected (${url})`, weight: 15 });
    tags.push("shortener");
    score += 15;
  }
  if (/https?:\/\/\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/|$)/.test(url)) {
    reasons.push({ code: "link_ip", label: "Raw IP address used instead of a domain", weight: 20 });
    tags.push("ip-url");
    score += 20;
  }
  if (/xn--/i.test(url)) {
    reasons.push({ code: "link_punycode", label: "Punycode domain may hide a lookalike address", weight: 20 });
    tags.push("punycode");
    score += 20;
  }

  const host = url.replace(/^https?:\/\//i, "").split("/")[0] ?? "";
  if ((host.match(/\./g) ?? []).length >= 4) {
    reasons.push({ code: "link_subdomains", label: `Excessive subdomains in ${host}`, weight: 10 });
    tags.push("deep-subdomain");
    score += 10;
  }

  const topLevelDomain = host.split(".").pop()?.toLowerCase() ?? "";
  const tld = `.${topLevelDomain}`;
  if (RISKY_TLDS.includes(tld)) {
    reasons.push({ code: "link_tld", label: `Risky top-level domain (${tld})`, weight: 12 });
    tags.push("risky-tld");
    score += 12;
  }

  for (const typosquat of TYPOSQUATS) {
    if (typosquat.pattern.test(url)) {
      reasons.push({ code: "typosquat", label: `Possible ${typosquat.brand} lookalike in the address`, weight: 20 });
      tags.push("typosquat");
      score += 20;
      break;
    }
  }

  return score;
}

function analyzePhone(content: string, reasons: ScanReason[], tags: string[]): number {
  let score = 0;
  const digits = content.replace(/\D/g, "");
  if (!digits) return 0;

  if (digits.length < 6) {
    reasons.push({ code: "phone_short", label: "Short-code number may be premium or suspicious", weight: 15 });
    tags.push("short-code");
    score += 15;
  }
  if (/^(?:\+?234|\+?233|\+?225)/.test(content)) {
    reasons.push({ code: "phone_high_risk_cc", label: "Country code appears in known scam campaigns", weight: 15 });
    tags.push("high-risk-cc");
    score += 15;
  }
  if (/^\+?1?(900|976)/.test(digits)) {
    reasons.push({ code: "phone_premium", label: "Premium-rate number prefix (900/976)", weight: 18 });
    tags.push("premium");
    score += 18;
  }
  if (digits.length > 15) {
    reasons.push({ code: "phone_malformed", label: "Number contains more digits than expected", weight: 8 });
    tags.push("malformed-number");
    score += 8;
  }

  return score;
}

function levelFor(score: number): ThreatLevel {
  if (score >= 70) return "danger";
  if (score >= 30) return "suspicious";
  return "safe";
}

function recommendationFor(level: ThreatLevel): string {
  if (level === "danger") {
    return "High risk. Do not click links, reply, share OTPs, or make payments. Block the sender and contact your bank or local cybercrime service through a trusted channel.";
  }
  if (level === "suspicious") {
    return "Treat this with caution. Verify the sender through a trusted channel, avoid unknown links, and do not share personal information.";
  }
  return "No strong scam indicators detected. Stay alert, and never share OTPs, passwords, or card details.";
}

export function analyzeScam(inputType: ScanInputType, content: string): ScamScanResult {
  const text = content.trim();
  const reasons: ScanReason[] = [];
  const tags: string[] = [];
  let score = 0;

  for (const rule of RULES) {
    if (rule.patterns.some((pattern) => pattern.test(text))) {
      reasons.push({ code: rule.code, label: rule.label, weight: rule.weight });
      tags.push(rule.tag);
      score += rule.weight;
    }
  }

  for (const typosquat of TYPOSQUATS) {
    if (typosquat.pattern.test(text) && !tags.includes("typosquat")) {
      reasons.push({ code: "typosquat_text", label: `Possible ${typosquat.brand} lookalike in the content`, weight: 20 });
      tags.push("typosquat");
      score += 20;
      break;
    }
  }

  const urls = inputType === "url" ? [text] : extractUrls(text);
  const seen = new Set<string>();
  for (const url of urls) {
    if (seen.has(url)) continue;
    seen.add(url);
    score += analyzeUrl(url, reasons, tags);
  }

  if (inputType === "phone") score += analyzePhone(text, reasons, tags);

  const threatScore = Math.max(0, Math.min(100, Math.round(score)));
  const threatLevel = levelFor(threatScore);

  return {
    threatScore,
    threatLevel,
    reasons,
    recommendation: recommendationFor(threatLevel),
    tags: [...new Set(tags)],
  };
}