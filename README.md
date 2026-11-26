# PROXIFY.DESIGN

Full-stack micro-task earning and automated verification platform built with React, TypeScript, Tailwind CSS, Express, and SQLite (`better-sqlite3`).

## Setup & Local Development

1. Install dependencies:
   ```bash
   npm install
   ```
2. Configure environment variables (optional in dev; copy `.env.example` to `.env`):
   - `ADMIN_EMAIL` and `ADMIN_PASSCODE` (optional override; if unset, visit `/admin` to claim operator access on first run)
   - `BKASH_APP_KEY`, `BKASH_APP_SECRET`, `BKASH_USERNAME`, `BKASH_PASSWORD` (optional bKash merchant payout credentials)
   - `NAGAD_MERCHANT_ID`, `NAGAD_PUBLIC_KEY`, `NAGAD_PRIVATE_KEY` (optional Nagad merchant payout credentials)
3. Start the development server on port `3000`:
   ```bash
   npm run dev
   ```

## Production Build & Deployment

1. Build the Vite frontend bundle:
   ```bash
   npm run build
   ```
2. Start the production server (`NODE_ENV=production`):
   ```bash
   NODE_ENV=production npm start
   ```
3. Set `ADMIN_PASSCODE`, `ADMIN_EMAIL`, and `SESSION_SECRET` in your hosting environment secrets before sharing publicly.
