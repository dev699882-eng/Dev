# DevPrime – subscribe-to-unlock study site

Stack: Node 18+, Express, SQLite (better-sqlite3), signed-cookie sessions, Google OAuth + YouTube Data API v3.

## 1. Google setup (needed for real verification)
1. console.cloud.google.com → new project → enable **YouTube Data API v3**.
2. OAuth consent screen → External. Add scope `.../auth/youtube.readonly`.
3. Credentials → OAuth client ID (Web). Authorized redirect URI: `https://YOUR-DOMAIN/auth/callback` (and `http://localhost:3000/auth/callback` for testing).
4. Put Client ID/Secret in `.env`.
**Important:** `youtube.readonly` is a sensitive scope. Until Google approves your app (verification), only up to 100 added "Test users" can log in. Submit for verification before launching publicly.

## 2. Run locally
```
cp .env.example .env   # fill in values
npm install
npm start              # http://localhost:3000   admin: /admin.html
```

## 3. Deploy (Render / Railway / any VPS)
- Build: `npm install`, Start: `npm start`, env `NODE_ENV=production`.
- Set all `.env` variables; `BASE_URL` must be your https URL.
- Attach a **persistent disk** and set `DATA_DIR` to it (holds database + PDFs; otherwise they vanish on redeploy).
- HTTPS is required (secure cookies).

## Security notes
PDFs live outside `public/`, are served only via `/api/files/:id` after access check, with random filenames and `no-store`. Admin routes need the admin session; login is rate-limited; mutating calls require a custom header (CSRF). A subscriber who can view a PDF can technically save it — no web system can fully prevent that.
