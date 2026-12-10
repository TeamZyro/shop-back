# AoiNetwork ID Shop Backend (Pyrogram v2)

FastAPI microservice powering the AoiNetwork Telegram ID Shop:
- `GET /health` — Health & configuration check
- `POST /inspect` — Reads phone number, Telegram profile, 2-step status (`GetPassword`), and baseline active session hashes (`GetAuthorizations`) from a Pyrogram v2 string session
- `POST /poll-order` — Polls official Telegram `777000` login OTPs and verifies new device logins via `GetAuthorizations`
- `POST /release-session` — Releases a pooled in-memory Pyrogram client

## Setup & Deploy

1. Copy `.env.example` to `.env` and set:
   - `TELEGRAM_API_ID` & `TELEGRAM_API_HASH` (from https://my.telegram.org)
   - `SHOP_BACKEND_SECRET` (any strong random secret)
2. Run locally:
   ```bash
   pip install -r requirements.txt
   uvicorn main:app --host 0.0.0.0 --port 8080
   ```
3. Or deploy this `shop-backend/` directory to Railway, Heroku, Render, or a VPS using `Procfile` or `Dockerfile`.
4. Open **AoiNetwork Admin Panel → ID Shop → Backend Config** and enter your deployed URL and `SHOP_BACKEND_SECRET`, then click **Test connection**.
