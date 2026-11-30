# OFFERtrust

> Check a job offer before you trust it. Upload it, get an explainable fraud score, and let the employer confirm it.

OFFERtrust is a web application for checking recruitment offer letters. A candidate uploads an offer (PDF, PNG/JPG or text), the app pulls out the key fields and runs eleven fraud checks, and the result is a trust score from 0 to 100 with a plain-language reason for every check that fired. HR staff at the named company can then confirm or reject the offer, and the decision is signed with an HMAC stamp. Candidates can share chosen fields of a verified offer with someone else for a limited time. Admins review scam reports and keep an evidence-backed blacklist.

It is a FastAPI backend with a plain HTML, CSS and JavaScript frontend (no build step), stored in SQLite by default.

## Who it is for

|Role|What they do|
|-|-|
|**Candidate**|Uploads an offer, reads the score and the reasons behind it, shares selected fields of a verified offer with an email address for a limited time, and can revoke that share. Anyone signed in can report a scam.|
|**HR**|Sees the queue of pending offers that name their company and confirms or rejects them. The decision is stored with a tamper-evident stamp.|
|**Company admin**|Has the same verification rights as HR for their company. Must register with an email on the company's domain.|
|**Platform admin**|Reviews fraud reports, creates blacklist entries (each needs an accepted report with an evidence file) and resolves appeals. Cannot be self-registered.|

## Main features

* Upload of PDF, PNG, JPG or TXT offers, up to 5 MB, checked by file signature and not just by extension.
* Field extraction (company, role, pay, dates, HR contact) with Google Gemini when a key is set, otherwise with built-in rules.
* Eleven transparent fraud signals and a rule-based score (see below). The only AI-driven input is one optional signal, `ai\_scam\_language`, which is skipped when no Gemini key is set.
* HR verification queue with HMAC-SHA256 stamps that are re-checked every time a record is read.
* Consent-based sharing: choose the fields, set an expiry (at most 90 days), revoke at any time. Each view is written to the audit log.
* Fraud reports with optional evidence, a public blacklist, appeals, and an audit log of key actions.
* Compensation figures and the extracted offer data are encrypted in the database with Fernet.

## How the fraud check works

```mermaid
flowchart LR
    U\["Browser pages<br/>(HTML, CSS, JS)"] --> M\["FastAPI + middleware<br/>(host check, GZip, CSRF, CORS, security headers)"]
    M --> R\["Routers<br/>(auth, offers, verification,<br/>consent, reports and blacklist)"]
    R -->|offer upload| X\["Text extraction<br/>PDF: pypdf | TXT: decode<br/>PNG/JPG: Tesseract OCR"]
    X --> E\["Field extraction<br/>Gemini if key set, else rules"]
    E --> F\["Fraud scorer<br/>11 signals"]
    R --> DB\[("SQLite<br/>(or DATABASE\_URL)")]
    F --> DB
    R -->|saves file| UP\[("uploads/<br/>random file names")]
```

Every offer starts at 100. Each triggered signal subtracts its weight, and the result is clamped to 0-100.

|Signal|Weight|Severity|Fires when|
|-|-|-|-|
|`exact\_duplicate`|65|critical|The file's SHA-256 matches an offer uploaded by a different candidate.|
|`near\_duplicate`|35|high|SimHash distance of 3 or less to another candidate's offer.|
|`domain\_mismatch`|25|high|The HR email domain differs from the matched company's registered domain.|
|`free\_mail\_sender`|25|high|The HR email is on a free webmail domain (gmail.com, yahoo.com, outlook.com and 10 others in the code).|
|`blacklisted\_company`|70|critical|The company name or email domain matches an active blacklist entry.|
|`payment\_request`|65|critical|The text asks for a deposit, registration, training, laptop or similar fee.|
|`urgency\_pressure`|15|medium|Phrases such as "accept within 24 hours" or "limited slots".|
|`unrealistic\_compensation`|20|medium|Pay is more than 3x the role's maximum in `config/salary\_bands.json`.|
|`missing\_fields`|20|medium|Two or more of company, role, CTC, joining date, HR email are missing.|
|`date\_inconsistency`|20|medium|Joining date before offer date, offer date over 180 days ahead, or older than 5 years.|
|`ai\_scam\_language`|25|high|Gemini rates scam likelihood at 0.70 or more. Skipped when no key is set or the call fails.|

**Verdict bands**

|Verdict|Condition|
|-|-|
|Likely Genuine|score 75 or more and no critical signal|
|Needs Review|score 40 to 74 and no critical signal|
|Likely Fake|score below 40, or any critical signal (the score is then capped at 35)|

A "Likely Fake" result also sets the offer's status to `flagged`. The thresholds are settings (`VERDICT\_GENUINE\_THRESHOLD`, `VERDICT\_REVIEW\_THRESHOLD`).

## Tech stack

* Python 3.11 or newer, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2
* SQLite (WAL mode) by default, any SQLAlchemy URL through `DATABASE\_URL`
* Argon2id (argon2-cffi), PyJWT, `cryptography` (Fernet)
* pypdf for PDFs, pytesseract (needs the Tesseract program) for images
* `google-genai` with Gemini 2.5 Flash, optional
* Vanilla HTML, CSS and JavaScript with self-hosted fonts, no CDN
* pytest, pytest-cov, Ruff, Docker, GitHub Actions

## Quick start

```bash
python -m venv venv
source venv/bin/activate          # Windows (PowerShell): .\\venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
python scripts/generate\_env.py
python -m uvicorn app.main:app --reload
```

Then open http://localhost:8000.

* `scripts/generate\_env.py` writes a `.env` with fresh random secrets and never prints them. It refuses to overwrite an existing `.env` unless you pass `--force`. The app will not start without these secrets.
* Do not change `ENCRYPTION\_KEY` once you have data: the app then refuses to start against that database, because it can no longer decrypt it.
* Use `python -m pip install -r requirements-dev.txt` instead if you also want the test and lint tools.
* **Windows:** the same commands work in PowerShell or Command Prompt (`python` may be `py`).
* **Image offers need Tesseract.** It is a separate program, not a pip package. On Debian/Ubuntu: `sudo apt install tesseract-ocr tesseract-ocr-eng`. On Windows, install it from the [UB Mannheim builds](https://github.com/UB-Mannheim/tesseract/wiki) and make sure `tesseract` is on your `PATH`. Without it, PNG/JPG uploads are rejected with HTTP 422. PDF and text uploads do not need it. Scanned PDFs are not OCR'd, so a PDF without a text layer yields no text.
* Optional: set `GEMINI\_API\_KEY` in `.env` to use Gemini for extraction and the scam-language signal.
* Interactive API docs are served at `/docs`.

## Quick Access sample logins

The login page has a "Quick One-Click Access" panel, and the landing page has a similar one, with one button per role (candidate, HR, company admin, admin). They sign you in as sample users that the app creates at startup, so reviewers can look around without registering. They are for showcase only.

Setting `DEMO\_MODE=false` switches the one-click buttons off (the endpoint answers 404). **It does not remove the sample accounts.** They are still created at startup and can still sign in through the normal login form with their published sample passwords. Do not run a real deployment with this data in it: use a fresh database and delete or disable the sample users first.

## Running tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m pytest --cov=app -q     # with coverage
python -m ruff check .
python scripts/verify\_app\_startup\_and\_pages.py
```

The suite generates its own random secrets and a throwaway database, so it needs no `.env`. CI (`.github/workflows/ci.yml`) runs Ruff, `pip-audit` (non-blocking) and pytest with a minimum of 85% coverage on Python 3.11. A few tests start a separate Python process. They now start from a copy of your environment, which is meant to make them work on Windows too; that has not been verified on Windows.

## Deploying to Render

`render.yaml` describes a Docker web service on the free plan with a `/health` check. The Docker image installs Tesseract.

1. Run `python scripts/generate\_env.py` locally and copy the values of `JWT\_SECRET`, `VERIFICATION\_SECRET` and `ENCRYPTION\_KEY` into the service's environment settings in the Render dashboard. The blueprint marks all three as `sync: false`, so their values are not stored in the file and must be set in the dashboard. Do not commit `.env`.
2. Set `ALLOWED\_HOSTS` to your real hostname, as a JSON list, for example `\["your-app.onrender.com"]`. Requests with any other `Host` header get HTTP 400, health checks included. If it still contains `"\*"` in production, the app logs a warning at startup.
3. Optionally add `GEMINI\_API\_KEY`. Set `DEMO\_MODE` as you see fit; the blueprint sets it to `true`.

In every environment, production included, the app refuses to start if a secret is missing, shorter than 32 characters, a placeholder, or a value that was published earlier. `ENCRYPTION\_KEY` must be a valid Fernet key.

**Free plan limits:** the service sleeps when idle, and its disk is ephemeral. The SQLite database and uploaded files are reset on restarts and deploys, and sample data is re-created at startup. For real use, point `DATABASE\_URL` at a managed database and store uploads somewhere durable.

## Security overview

* Passwords: Argon2id, at least 10 characters with a letter and a digit. Five failed logins lock the account for 15 minutes. Login is limited to 5 attempts a minute per IP.
* Sessions: JWT in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` when `ENVIRONMENT=production`). Writes need a double-submit CSRF token (login, register and Quick Access are exempt).
* Headers: Content-Security-Policy with `script-src 'self'` (no inline scripts), `X-Frame-Options: DENY`, `nosniff`, referrer and permissions policies. HSTS is sent in production only.
* Data: compensation and extracted offer data are Fernet-encrypted at rest. The uploaded file itself is stored as is, in `uploads/` under a random name.
* Access control: role checks on every protected route. Another user's offer returns 404, not 403.
* Uploads: signature check, 5 MB limit, rate limits on uploads (10 a minute), re-analysis (15 a minute) and reports (5 an hour per user).
* Secrets: no defaults, validated at startup, error messages name the variable and never its value.
* Known limits: rate limiting is in memory and per process, and takes the client IP from `X-Forwarded-For` when present. SQLite allows a single writer. There is no migration tool, tables are created at startup.

Details are in [docs/SECURITY.md](docs/SECURITY.md), [docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md), [docs/architecture.md](docs/architecture.md) and [docs/EFFICIENCY.md](docs/EFFICIENCY.md).

## Credits

Built on an open base project by KRISHNA PANJREKAR

