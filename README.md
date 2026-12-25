# QuickLab — Multi-Hospital Blood Test & Lab Reports Server (v3.0.0)

Full-stack Node.js + Express server with completely separated **Patient Portal (`/`)** and **Multi-User Hospital Admin Portal (`/admin`)**.

## Key Features
- **Multi-Hospital Accounts (`/admin`)**: No default PIN or hardcoded credentials. Any hospital or diagnostic lab can click **Create Account**, pick a unique username, set their own password, and receive a personal Recovery Key.
- **Account Recovery**: Includes **Forgot Password** (6-digit verification code valid for 10 minutes, emailed automatically if `RESEND_API_KEY` is configured or verified via Recovery Key) and **Forgot Username** (lookup via registered mobile number and email).
- **Strict Data Isolation**: Each admin account only sees and manages its own hospital's reports and branding.
- **Separate Patient Portal (`/`)**: Zero admin links. Patients enter their mobile number or Report ID to receive live blood test report updates (SSE), view official printable certificates, and save PDFs.
- **Instant Patient Delivery**: 1-click blood test templates (CBC, Blood Sugar/HbA1c, Lipid, LFT, KFT, Thyroid), auto Low/Normal/High flagging, and 1-click WhatsApp/SMS sharing.

## Deploy on Render (Free)
1. Push this `quicklab` folder to a GitHub repository.
2. In Render, click **New + -> Blueprint** (or **Web Service**) and connect the repository.
3. Build Command: `npm install` | Start Command: `npm start`.
4. Optional email OTP delivery: add `RESEND_API_KEY` and `MAIL_FROM` in Render Environment Variables.
5. Share `https://your-site.onrender.com/` with patients, and open `https://your-site.onrender.com/admin` to create your hospital admin account.
