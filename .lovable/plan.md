# Phase 2 — Wire ScamShield backend to frontend

Implement all backend business logic so the existing frontend pages become fully functional. No frontend changes needed (the pages already call `/api/*` endpoints via `ScamShield.api`).

## 1. Auth (`backend/controllers/authController.js`)
- `register`: validate name/email/password, check duplicate, `bcrypt.hash` (12 rounds), create `User`, issue JWT (`sub`, `email`; 7-day expiry), log `ActivityLog` "registered", return `{ token, user }`.
- `login`: lookup by email (case-insensitive), `bcrypt.compare`, issue JWT, log "signed_in", return `{ token, user }`. Generic error on failure.
- `logout`: log "signed_out" if auth present, return `{ ok: true }`.
- `forgotPassword`: generate random token, hash + store on `User.resetTokenHash` + `resetTokenExpires` (1h), return `{ ok: true, resetToken }` in dev (so the reset page link works without email infra). Always 200 to avoid enumeration.
- `resetPassword`: validate token hash + expiry, set new bcrypt password, clear reset fields, log "password_reset".
- `me`: return sanitized `req.user`.
- Add `backend/utils/token.js` helpers: `signToken(user)`, `sanitizeUser(user)`.

## 2. Scan engine (`backend/utils/scanEngine.js`)
Rule-based analyzer returning `{ threatScore (0–100), threatLevel, reasons[], recommendation, tags[] }`.

Rule categories with weights:
- Urgency ("act now", "immediately", "final notice", "24 hours") — 12
- OTP / credential requests ("OTP", "CVV", "PIN", "password", "verify account") — 20
- Money lures ("won", "prize", "lottery", "cashback", "refund pending") — 15
- Investment scams ("guaranteed returns", "double your money", "crypto opportunity") — 18
- Job scams ("work from home", "earn ₹X per day", "no experience") — 10
- Courier scams ("delivery failed", "customs fee", "reschedule") — 12
- Fake bank / UPI ("KYC", "account blocked", "UPI expire", suspicious UPI IDs) — 18
- Impersonation ("your bank", "IT department", "police", "govt") — 10
- Suspicious links: URL shorteners (bit.ly, tinyurl, t.co, is.gd), IP-address URLs, punycode/xn--, excessive subdomains, non-standard TLDs (.zip, .top, .xyz, .click) — 15
- Typosquatting for common brands (paypa1, arnazon, g00gle, faceb00k) — 20
- Phone heuristics for `inputType=phone`: premium/short numbers, known scam prefixes, non-e164 with country mismatch — 15
- Email heuristics for `inputType=email`: display name vs domain mismatch, freemail claiming to be a bank — 15

Score = min(100, sum of matched weights). Level: `<30 safe`, `30–69 suspicious`, `>=70 danger`. Recommendation string per level. Each matched rule pushed as `{ code, label, weight }`.

## 3. Scans (`backend/controllers/scanController.js`)
- `create`: validate `inputType` ∈ {text,email,url,phone}, `content` 1–10000. Run `analyze`, persist `Scan` (userId, inputType, content, threatScore, threatLevel, reasons, tags, recommendation), log activity, return the saved doc.
- `list`: query params `q`, `level`, `type`, `limit` (default 25, max 100), `page`. Filter by `userId`, regex `content` for `q`, level/type filters. Return `{ items, total }` sorted by `createdAt desc`.
- `getOne`: by id + userId.
- `remove`: delete by id + userId, log activity.
- `exportCsv`: stream all user scans as CSV with headers `id,createdAt,inputType,threatLevel,threatScore,content`; content quoted/escaped.

## 4. Dashboard (`backend/controllers/dashboardController.js`)
- `stats`: aggregate on `Scan` for `userId` — totalScans, counts per level, average threatScore (rounded) as `riskScore`.
- `alerts`: return `Notification` docs (global + per-user) or the static fallback the frontend already renders.
- `activity`: last 20 `ActivityLog` entries for user.

## 5. Profile (`backend/controllers/profileController.js`)
- `get`: sanitized user.
- `update`: update `name`, `avatarUrl` (whitelisted), return updated sanitized user, log "profile_updated".

## 6. Validation & routes
- Add express-validator chains on `backend/routes/auth.js` for register/login/forgot/reset (email format, password ≥ 8, name length, token length).
- Ensure `backend/routes/scans.js` mounts `POST /`, `GET /`, `GET /export`, `GET /:id`, `DELETE /:id` with `requireAuth` and validators.

## 7. Models — minor additions
- `User`: ensure fields `passwordHash`, `resetTokenHash`, `resetTokenExpires`, `avatarUrl`, timestamps. Add if missing.
- No schema changes needed to `Scan`, `ActivityLog`, `Notification` beyond what Phase 1 defined; extend only if a field is missing.

## 8. Activity logging helper
`backend/utils/activity.js` → `log(userId, action, meta)` writing an `ActivityLog` doc; used by controllers.

## Technical notes
- Runtime remains Node/Express/MongoDB — code is generated for local `npm run dev` in `/backend`; the Lovable preview cannot execute it.
- JWT secret from `process.env.JWT_SECRET` (already in `.env.example`).
- All controllers use `try/catch` and forward errors to `errorHandler`.
- No frontend edits — pages already consume these response shapes.

## Deliverables
Edited: `authController.js`, `scanController.js`, `dashboardController.js`, `historyController.js` (delegate to scan list/remove or remove file if unused), `profileController.js`, `scanEngine.js`, `routes/auth.js`, `routes/scans.js`, `models/User.js` (only if fields missing).
New: `backend/utils/token.js`, `backend/utils/activity.js`.
