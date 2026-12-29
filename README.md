# Your Partner AI — V1.0 Project Package

## Folder Structure
- `frontend/index.html` — Complete V1.0 Final Demo (204 Pro & OS Core modules, 351 JS functions, #04 Floating Glass Spheres).
- `backend/backend_main.py` — Zero-Trust FastAPI gateway (JWKS JWT auth, CORS allowlist, SSRF guard, PQC CryptoProvider interface, Circuit Breakers, 429 fallback).
- `backend/requirements.txt` — Python dependencies.
- `backend/.env.example` — Safe server-only environment variable template.
- `supabase/supabase_schema.sql` — 12 hardened PostgreSQL tables with strict RLS, column locks, `security_invoker = true` views, and pinned `search_path`.

## Quick Start in VS Code Terminal

### 1. Run Frontend Locally
Open `frontend/index.html` with VS Code **Live Server**, or run:
```bash
cd frontend
python -m http.server 3000
```
Visit `http://localhost:3000`.

### 2. Run Backend Locally
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn backend_main:app --reload --port 8000
```
Visit `http://localhost:8000/health`.

### 3. Supabase Database
1. Create a Supabase project.
2. Open **SQL Editor** and run `supabase/supabase_schema.sql`.
3. Test RLS as `anon`, User A, and User B before public launch.

### 4. Push to GitHub
```bash
git init
git add .
git commit -m "Freeze Your Partner AI V1.0"
git tag v1.0.0
```
(Verify `.env` is NOT staged before pushing!)
