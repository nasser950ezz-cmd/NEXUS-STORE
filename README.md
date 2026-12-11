# NEXUS STORE — Railway-ready Full-stack V1.1

Responsive Arabic RTL digital storefront + Node.js/Express API + PostgreSQL.

## Included
- Responsive storefront for phones, tablets, laptops and desktops.
- PostgreSQL-backed catalog, accounts, sessions and orders.
- Argon2 password hashing; opaque random session tokens stored as SHA-256 hashes; HttpOnly/SameSite cookies.
- Rate limits, request validation, parameterized SQL, security headers and role-protected admin APIs.
- Admin dashboard for orders and products.
- Customer can submit a bank-transfer reference for review; this does NOT verify or collect money.
- PostgreSQL startup retry and Railway health check configuration.

## Important limitations
This is a deployable foundation, not yet a live-commerce system. No payment gateway, supplier, automatic game top-up, customer support integration, or real stock validation is connected. Catalog prices are samples. Manual payment references must be checked independently in the merchant's bank/provider account before an admin marks an order paid. Never request game passwords, OTPs, recovery codes, or card details.

## Deploy on Railway
1. Create a new Railway project.
2. Add a PostgreSQL service. Railway exposes a private `DATABASE_URL` to services in the same project.
3. Add this project as a GitHub repo/service (recommended), or deploy the project folder using Railway's supported CLI workflow.
4. In the app service's Variables, add:
   - `NODE_ENV` = `production`
   - `DATABASE_URL` = `${{Postgres.DATABASE_URL}}` (replace `Postgres` with the exact name of your database service; service names are case-sensitive)
   - `SESSION_SECRET` = a unique random secret of at least 32 characters
   - `ADMIN_NAME` = your store admin display name
   - `ADMIN_EMAIL` = a new private email address not already registered as a customer
   - `ADMIN_PASSWORD` = a long, unique password (10+ characters)
   - `COOKIE_SECURE` = `true`
5. Deploy. Railway reads `railway.json`, runs `npm start`, and checks `/api/health`.
6. In the app service Settings → Networking, generate a public domain. Open it and confirm `/api/health` reports `database: connected`.
7. Sign in using the admin email/password configured before the first successful database bootstrap. Keep credentials private.

Do not set `DATABASE_SSL=true` for Railway's private Postgres connection unless the database provider specifically requires it. The app binds to Railway's injected `PORT` on `0.0.0.0`.

## Local development
- Node.js 20+
- PostgreSQL 14+
- `npm install`
- Copy `.env.example` to `.env`, fill the values, then `npm start`.

## Payment and supplier roadmap
Integrate a hosted checkout only after a verified merchant account and sandbox credentials are available. Verify signed webhooks server-side; never trust a browser redirect or client-provided payment status. Supplier integrations require authorized supplier APIs and documented fulfillment rules.
