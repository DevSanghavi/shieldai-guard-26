# ScamShield AI

Production-ready scam-detection SaaS. Analyzes messages, emails, URLs, and phone numbers, explaining **why** something is suspicious — not just Safe/Scam.

Stack: **Node.js + Express + MongoDB (Mongoose)** backend, **vanilla HTML/CSS/JS** frontend, JWT auth, bcrypt, Helmet, CORS, rate limiting.

> ⚠️ This stack does not run inside the Lovable live preview (Lovable's runtime is edge/serverless, not a Node host). Clone this repo and run locally, or deploy to Render / Railway / Fly / a VPS.

---

## Project structure

```
scamshield-ai/
├── backend/
│   ├── config/          # db + env
│   ├── models/          # Mongoose schemas
│   ├── controllers/     # request handlers
│   ├── routes/          # express routers
│   ├── middleware/      # auth, validation, rate limit, errors
│   ├── utils/           # scan engine, helpers
│   ├── uploads/         # user uploads (screenshots)
│   ├── server.js
│   ├── package.json
│   └── .env.example
├── frontend/
│   ├── index.html       # landing page
│   ├── pages/           # auth, dashboard, scan, history, profile
│   └── assets/
│       ├── css/
│       ├── js/
│       └── images/
└── README.md
```

## Installation

```bash
# 1. Backend
cd backend
cp .env.example .env      # fill in MONGO_URI, JWT_SECRET
npm install
npm run dev               # http://localhost:5000

# 2. Frontend (served by Express in production, or open directly in dev)
# Static files at frontend/ — Express serves them from /
```

## Environment variables (`backend/.env`)

| Key              | Description                              |
| ---------------- | ---------------------------------------- |
| `PORT`           | Backend port (default 5000)              |
| `MONGO_URI`      | MongoDB connection string                |
| `JWT_SECRET`     | Long random string for signing tokens    |
| `JWT_EXPIRES_IN` | Token lifetime, e.g. `7d`                |
| `CLIENT_ORIGIN`  | Frontend origin for CORS (e.g. `*` dev)  |
| `NODE_ENV`       | `development` / `production`             |

## Roadmap

- **Phase 1 (done):** full UI + backend skeleton, models, route stubs.
- **Phase 2 (next):** wire auth (JWT + bcrypt), scan detection engine, history CRUD, dashboard stats, validation, rate limiting.

## API surface (Phase 2)

```
POST   /api/auth/register
POST   /api/auth/login
POST   /api/auth/forgot-password
POST   /api/auth/reset-password
POST   /api/auth/logout
GET    /api/profile
PATCH  /api/profile

POST   /api/scans                # run a scan
GET    /api/scans                # list (search/filter/paginate)
GET    /api/scans/:id
DELETE /api/scans/:id
GET    /api/scans/export         # CSV export

GET    /api/dashboard/stats
GET    /api/dashboard/alerts
GET    /api/dashboard/activity
```

## License

MIT
