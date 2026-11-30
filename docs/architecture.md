# OFFERtrust — Architecture

## Overview

OFFERtrust is a FastAPI application with a layered architecture:

```
Routers → Services → Models → Database
```

| Layer | Location | Responsibility |
|-------|----------|----------------|
| **Routers** | `app/routers/` | HTTP request parsing, auth deps, rate-limiting |
| **Services** | `app/services/` | Business logic, fraud detection, verification |
| **Models** | `app/models/models.py` | SQLAlchemy ORM, composite indexes |
| **Core** | `app/core/` | Config, security, audit, constants, CSRF |
| **Database** | `app/core/database.py` | SQLite engine, PRAGMAs, session factory |
| **Static** | `app/static/` | Vanilla HTML/CSS/JS frontend |

## Request Flow

```
Browser → FastAPI → Middleware (GZip, CSRF, CORS, Security Headers)
       → Router → Dependency (auth, DB session, rate-limit)
       → Service → SQLAlchemy Session → SQLite (WAL mode)
       → Response (JSON) → Middleware → Browser
```

## Key Design Decisions

### Database
- **SQLite WAL mode** — concurrent reads without blocking writes
- **PRAGMAs on connect**: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`
- **Composite indexes** on `Offer(candidate_id, created_at)` and `Offer(company_id, status)` for the two most common list queries
- **Column-only queries** for list endpoints — heavy blobs (`analysis_json`, `encrypted_compensation`) are deferred

### Fraud Detection
- **11 weighted signals** evaluated per offer (SimHash near-duplicate, salary band, employment gap, company domain, etc.)
- **SimHash banded index** — `sim_band_0` through `sim_band_7` columns allow O(1) near-duplicate lookup without scanning all offers
- **Gemini API** used for LLM-based linguistic signals with rule-based fallback when `GEMINI_API_KEY` is unset

### Security
- **JWT HttpOnly cookies** — tokens never exposed to JS
- **Argon2id** password hashing (64 MB memory cost)
- **Fernet** field-level encryption for compensation data
- **HMAC-SHA256** verification stamps with `hmac.compare_digest`
- **Double-Submit CSRF** cookie pattern for state-mutating endpoints
- **Rate limiting** per IP with separate limits for login, uploads, and quick access endpoints

### Authentication & Authorization
- Role enum: `candidate`, `hr`, `company_admin`, `admin`
- Ownership enforced at service layer: non-owners receive 404 (not 403) to prevent enumeration
- Quick access mode: `POST /api/auth/demo/{role}` with generous rate limit for reviewers

### Frontend
- Vanilla HTML/CSS/JS — no build step, no CDN, no inline scripts (strict `script-src 'self'`)
- Shared modules: `js/api.js` (fetch wrapper), `js/auth.js` (nav, session), `js/ui.js` (toasts, tables)
- WCAG 2.2 AA: skip links, `aria-live`, `aria-describedby`, `forced-colors`, `prefers-reduced-motion`
