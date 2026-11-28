# Dr. Sivajith's Clinic (`ഡോ. ശിവജിത്ത് ക്ലിനിക്ക്`) — Razorpay + Cloudflare Workers Telemedicine System

## Included Files
- `index.html`: Patient Booking & WebRTC Portal (4 services: General OP ₹250, Medical OP ₹350, Surgical OP ₹350, Home Visits: General Dr ₹500 / Lab Tech ₹300, + ₹20 platform fee) with automatic Razorpay Checkout and KYC policy modal.
- `consultant.html`: MFA-locked Staff Portal for all 5 staff accounts (3 Online OP Doctors + 1 Home Visit Doctor + 1 Lab Technician).
- `admin.html`: MFA-locked Clinic Audit Console tracking live patients/consultants online, total bookings per service, staff payouts, and verified Razorpay payments.
- `worker.js`: Cloudflare Worker backend implementing Razorpay Orders API (`/api/payments/create-order`), HMAC-SHA256 Checkout verification (`/api/payments/verify-razorpay`), server-to-server Razorpay Webhook (`/api/payments/webhook`), real-time presence heartbeats, and WebRTC signaling.
- `wrangler.toml` & `.assetsignore`: Ready for Cloudflare Workers Builds (`sivajith-clinic`).
- `schema.sql`: Cloudflare D1 SQLite schema.

## Activating Live/Test Razorpay Keys (From Your Phone)
1. In **Cloudflare Dashboard -> Workers & Pages -> `sivajith-clinic` -> Settings -> Variables and Secrets**, add 3 secrets:
   - `RAZORPAY_KEY_ID` (`rzp_test_...` or `rzp_live_...`)
   - `RAZORPAY_KEY_SECRET` (your Razorpay API Secret)
   - `RAZORPAY_WEBHOOK_SECRET` (a secret string you choose)
2. In **Razorpay Dashboard -> Account & Settings -> Webhooks -> Add New Webhook**:
   - **Webhook URL**: `https://sivajith-clinic.<your-subdomain>.workers.dev/api/payments/webhook`
   - **Secret**: Same `RAZORPAY_WEBHOOK_SECRET`
   - **Active Events**: Check `payment.captured` and `order.paid`.
