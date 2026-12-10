# AoiNetwork ID Shop Backend (Pyrogram v2)

Standalone FastAPI + Pyrogram v2 microservice powering the AoiNetwork Telegram ID Shop:

- `GET /health` — Health & configuration check
- `POST /inspect` — Inspects a Pyrogram v2 string session to read phone number, 2-step status (`GetPassword`), and baseline active authorizations
- `POST /poll-order` — Reads recent login OTP messages from Telegram (`777000`) and verifies new-device logins via `GetAuthorizations`
- `POST /finalize-expired-order` — Anti-exploit expiry handler: runs a final `GetAuthorizations` check (so last-second logins are marked Sold instead of refunded) and automatically rotates/enables a fresh 2-Step cloud password whenever an OTP was exposed during the 10-minute window
- `POST /release-session` — Cleanly disconnects a pooled Pyrogram client after an order completes or expires

## Environment Variables

Copy `.env.example` to `.env` and set:

- `TELEGRAM_API_ID` — Your Telegram API ID from https://my.telegram.org
- `TELEGRAM_API_HASH` — Your Telegram API Hash from https://my.telegram.org
- `SHOP_BACKEND_SECRET` — Shared secret string configured in **AoiNetwork Admin Panel → ID Shop**
- `CLIENT_IDLE_TTL_SECONDS` — Optional idle timeout for pooled sessions (default `180`)

## Deploy

Works out of the box on **Railway**, **Heroku** (`Procfile`), **Render**, or **Docker** (`Dockerfile`).
Once deployed, paste the service URL and `SHOP_BACKEND_SECRET` into **Admin Panel → ID Shop** and click **Test connection**.
