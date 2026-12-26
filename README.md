# ScamShield AI

Full-stack fraud-warning app built with React + Vite, Python FastAPI and Neon PostgreSQL.

## Features
- Hindi and English indicators for banking/UPI/KYC, phishing links, jobs, loans, investments, delivery, government-benefit claims, tech support, prizes and impersonation.
- Backend API performs analysis and stores scan metadata.
- Aggregate scan counters from PostgreSQL.
- Privacy-first: original message text is processed but never stored in the database.
- Text uploads: TXT, EML, HTML, CSV and JSON (up to 1 MB).
- URLs are parsed as text and never opened or fetched.

## Architecture
- Frontend: React + Vite
- API: FastAPI on Vercel Functions
- Database: Neon PostgreSQL
- Endpoints: GET /api/health, POST /api/scan, GET /api/stats

## Local setup
1. Install Node.js and Python 3.11+.
2. Run npm install.
3. Run pip install -r requirements.txt.
4. Set DATABASE_URL to a Neon PostgreSQL connection string.
5. Create the scan_events table (schema below).
6. Run npm run dev for the frontend. Run FastAPI with a local ASGI server for API development.

## Database schema
```sql
CREATE TABLE IF NOT EXISTS scan_events (
 id BIGSERIAL PRIMARY KEY,
 risk_score SMALLINT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
 risk_level TEXT NOT NULL CHECK (risk_level IN ('low','medium','high')),
 categories TEXT[] NOT NULL DEFAULT '{}',
 signal_count INTEGER NOT NULL DEFAULT 0,
 url_count INTEGER NOT NULL DEFAULT 0,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scan_events_created_at ON scan_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_events_risk_level ON scan_events (risk_level);
```

## Limitations
Heuristic warning system only; not an antivirus or official fraud database. It can miss new scams and flag legitimate messages. No automatic WhatsApp/SMS monitoring, call blocking, sender verification or PDF/DOCX/image OCR. Never share OTPs, UPI PINs or passwords.

Live site: https://scamshield-ai-aditya-sharma121.vercel.app
