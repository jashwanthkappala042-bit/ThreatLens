# ThreatLens

**See the threat before you click.**

ThreatLens is a local, full-stack phishing and cyber-threat analysis app. It accepts a URL, an email/message, or an image (screenshot, QR code or photo), runs explainable heuristic analysis, and shows the evidence behind every result. Community reports, complaint-draft PDFs and scan-report PDFs are included.

> ThreatLens is an educational local analysis tool, not a security product or an authority. Scores are **heuristic and uncalibrated**. A low score is **not a guarantee of safety**, and no result is submitted anywhere automatically.

---

## What is implemented

### Analysis

- **URL scanner** — syntax/normalisation checks, DNS resolution, static URL features (punycode, brand impersonation, suspicious keywords and extensions, entropy, structural quirks), bounded HTTP fetch with per-hop redirect validation, and HTML analysis (forms, password fields, external form actions, iframes, scripts, hidden inputs).
- **Email/message scanner** — urgency, threats, credential requests, payment lures, impersonation, obfuscation and formatting heuristics, plus analysis of up to three extracted URLs.
- **Image scanner** — file-signature and pixel validation, QR decoding with OpenCV (optional pyzbar fallback), optional EasyOCR text extraction, and URL analysis of decoded content. Images are never stored.

- **Email attachment analysis** - the Email / Message scanner accepts supported attachments for bounded, non-executing extraction:
  - `.eml` - parses headers, plain/HTML body, URLs, and attachment metadata (no attachment execution).
  - `.txt` - safe text decoding and indicator/URL extraction.
  - `.pdf` - text extraction with `pypdf` (encrypted/scanned/oversized PDFs are reported as limited/inconclusive).
  - `.docx` - paragraph/table text and hyperlink extraction with `python-docx` (macros/embedded objects are never executed).
  - `.png/.jpg/.jpeg` - reuses the existing image/QR analysis pipeline.
  Limits (configurable): 5 files/scan, 5 MB per file, 10 MB total. Unsupported/malformed files are reported explicitly.
- **Explainable risk engine** — category grouping, diminishing returns, capped score, conservative floors, thresholds, a decision trace, and explicit limitations. Missing evidence produces `unknown`/inconclusive, never a fabricated “safe”.
- **Optional local ML** - three locally trained classifiers (static-feature URL, binary email, three-class SMS). The datasets are not committed, but the three trained artifacts are (11.85 MB total) so a fresh clone works without retraining. When an artifact is missing the ML stage reports itself as unavailable.

### Accounts and workspace

- Register/login with JWT access tokens; local accounts only.
- Anonymous scans are allowed; signing in saves scans to a history and dashboard.
- Scan history with filtering, search, deletion and access control.
- Dashboard with verdict counts, average score, 14-day activity, indicator categories and recent scans.
- Scan-report PDFs generated from the actual stored analysis.
- Complaint **draft** PDF generation (explicitly marked DRAFT, never submitted).

### Community and administration

- Community feed, posts, comments and reports.
- Community content is labelled unverified and is not independently analyzed by ThreatLens.
- Shared URLs are rendered as plain text, not clickable links.
- Reporting, automatic flagging after a configurable report threshold, an admin moderation queue, remove/restore, and report resolve/dismiss.
- Admin promotion through a local CLI script.

### Interface

- React SPA with dark (default) and light themes.
- Unified scanner (no separate scanner routes) with drag/drop, file picker and clipboard paste.
- Result tabs: Overview, Findings, Evidence, Decision trace, Limitations.
- Responsive SOC-style layout with a custom shield/lens SVG logo.
- Safe rendering: no raw HTML injection of untrusted content.

---

## Tech stack

| Layer | Technology |
| --- | --- |
| Frontend | React 19, JavaScript, Vite 6, React Router 7, Tailwind CSS 3, Axios, Lucide, Recharts |
| Backend | Python, Flask 3, Flask-JWT-Extended, Flask-CORS, SQLAlchemy 2 |
| Database | SQLite for local use; PostgreSQL via `DATABASE_URL` for deployment |
| Analysis | Requests, BeautifulSoup, Pillow, OpenCV, optional Playwright/pyzbar/EasyOCR |
| ML (optional) | scikit-learn, Pandas, NumPy, TF-IDF, Logistic Regression, Linear SVM, Random Forest, HistGradientBoosting, ComplementNB |
| PDF | ReportLab |
| Tests | pytest |

Tested locally with Python 3.14 and Node 24. Python 3.11+ and Node 20+ are the intended minimums.

---

## Project structure

```
threatlens/
  backend/
    app/
      routes/        auth, scans/history, dashboard, community, complaints, profile
      scanners/      URL, email, image, HTML, bounded HTTP, optional browser
      detection/     findings, URL features, email heuristics, ML loader, risk engine
      services/      scan orchestration, PDF generation
      utils/         URL safety, text helpers
      models.py      SQLAlchemy models
    tests/           82 backend tests
    scripts/         make_admin.py
    storage/         generated complaint PDFs (local, gitignored)
    run.py           local development server
    wsgi.py          production entry point (gunicorn)
    requirements.txt production dependencies
  frontend/
    src/
      components/    layout, guards, cards, badges, modals, evidence renderer
      context/       auth, theme, toast
      lib/           API client, formatting helpers
      pages/         landing, auth, scanner, results, dashboard, history,
                     community, moderation, complaints, profile, about, 404
    vercel.json      Vite build + SPA rewrite
  ml/                dataset downloader and reproducible training benchmarks
                     (raw datasets are gitignored; the 3 artifacts are committed)
  docs/              architecture, API, security, limitations, deployment
  render.yaml        Render Blueprint
  .env.example
```

See [`docs/architecture.md`](docs/architecture.md) for the request flow, data model and design trade-offs.

---

## Setup

### 1. Backend

From the project root (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set strong values for `SECRET_KEY` and `JWT_SECRET_KEY`. Generate them with:

```powershell
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

Start the API:

```powershell
.\.venv\Scripts\python.exe backend\run.py
```

The API listens on `http://127.0.0.1:5000` by default. Tables are created automatically on first start (`AUTO_INIT_DB=true`). The SQLite file defaults to `backend/instance/threatlens.db`.

Health check:

```powershell
Invoke-RestMethod http://127.0.0.1:5000/api/health
```

### 2. Frontend

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` to `http://127.0.0.1:5000`, so no frontend API URL is required during development.

### 3. Admin user (optional)

Register normally in the UI, then promote the account:

```powershell
.\.venv\Scripts\python.exe backend\scripts\make_admin.py --list
.\.venv\Scripts\python.exe backend\scripts\make_admin.py you@example.com
```

The moderation queue is available under **Moderation** after signing in as an admin.

### Production build

```powershell
cd frontend
npm run build
npm run preview
```

The build output is `frontend/dist`. The Flask backend does not serve the frontend bundle: locally Vite proxies `/api`, and in production Vercel serves `dist` while calling the Render API. See [`docs/deployment.md`](docs/deployment.md).

---

## Configuration

All backend settings are environment variables. See [`.env.example`](.env.example) for the full annotated list. Key values:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECRET_KEY` / `JWT_SECRET_KEY` | development placeholders | Signing keys; replace before any non-local use |
| `JWT_ACCESS_TOKEN_EXPIRES` | `3600` | Token lifetime in seconds |
| `DATABASE_URL` | `backend/instance/threatlens.db` (SQLite) | SQLAlchemy URL; use PostgreSQL when deployed |
| `STORAGE_DIR` | `backend/storage` | Complaint PDF storage |
| `CORS_ORIGINS` | local Vite origins | Allowed browser origins |
| `MAX_IMAGE_BYTES` / `MAX_IMAGE_PIXELS` | 5 MB / 25 MP | Upload limits |
| `MAX_TEXT_CHARS` | 20,000 | Email/message text limit |
| `MAX_ATTACHMENT_BYTES` | 5 MB | Per-attachment upload limit |
| `MAX_ATTACHMENTS_PER_SCAN` | 5 | Max files per email/message scan |
| `MAX_TOTAL_ATTACHMENT_BYTES` | 10 MB | Combined attachment size limit |
| `MAX_PDF_PAGES` / `MAX_PDF_TEXT_CHARS` | 25 / 50,000 | PDF extraction bounds |
| `MAX_DOCX_PARAGRAPHS` / `MAX_DOCX_TEXT_CHARS` | 2,000 / 50,000 | DOCX extraction bounds |
| `HTTP_CONNECT_TIMEOUT` / `HTTP_READ_TIMEOUT` | 4 s / 8 s | Outbound request bounds |
| `MAX_REDIRECTS` / `MAX_RESPONSE_BYTES` | 5 / 2 MB | Redirect and response bounds |
| `RATE_LIMIT_*` | 10–20 per minute | In-process request limits |
| `ENABLE_BROWSER_SCAN` | `false` | Optional Playwright analysis |
| `ENABLE_OCR` | `false` | Optional EasyOCR text extraction |
| `SMS_MAX_CHARS` | `700` | Body-only messages at or below this length use the 3-class SMS model |
| `ALLOW_PRIVATE_NETWORK_TARGETS` | `false` | **Tests only**; defeats SSRF protection |

Optional capabilities are disabled by default. Enabling a flag does not install its dependency, and `ENABLE_EXTERNAL_REPUTATION` has no provider wired up in this build.

### Optional dependencies

```powershell
# OCR (downloads model weights on first use)
.\.venv\Scripts\python.exe -m pip install easyocr

# Isolated Chromium rendering
.\.venv\Scripts\python.exe -m pip install playwright
.\.venv\Scripts\python.exe -m playwright install chromium
```

Then set `ENABLE_OCR=true` and/or `ENABLE_BROWSER_SCAN=true` in `.env`. Review the resource and isolation implications before enabling either.

### Optional ML

Three optional classifiers are trained from public, licensed corpora. The raw
datasets and training logs are gitignored; the three trained artifacts are
committed so the app works from a fresh clone.

```powershell
# 1. Download the datasets (CC BY 4.0) and write SHA-256 checksums.
.\.venv\Scripts\python.exe ml\download_datasets.py

# 2. Reproducible benchmarks; the best deployable model is saved per task.
.\.venv\Scripts\python.exe ml\train_url_models.py
.\.venv\Scripts\python.exe ml\train_email_models.py
.\.venv\Scripts\python.exe ml\train_sms_models.py
```

Outputs:

- `ml/models/url_model.joblib` — static-URL-feature model (no network fetch)
- `ml/models/email_model.joblib` — TF-IDF text pipeline
- `ml/models/sms_model.joblib` — three-class `ham`/`spam`/`smishing` pipeline
- `ml/reports/*_comparison.json` - every compared model, split sizes and metrics

Measured on the untouched test split after refitting the validation winner:

| Task | Deployable test accuracy | Macro-F1 | AUC | Test rows |
| --- | --- | --- | --- | --- |
| URL (26 static features) | 0.9520 | 0.9514 | 0.9881 | 37,163 |
| Email (word TF-IDF + linear SVM) | 0.9866 | 0.9866 | 0.9988 | 29,973 |
| SMS (3-class) | 0.9698 | 0.8989 | 0.9885 (OVR) | 893 |

The URL figure uses only features computable before fetching a page. Dataset-only
and leaky-feature tiers score ~0.998-1.000 and are reported separately as an
upper bound, not as deployable performance.

The app also accepts your own CSV through the lightweight
`ml/train_custom_email_model.py` and `ml/train_custom_url_model.py` scripts
(`--data`, `--dataset-name`, `--dataset-license`). They write `custom_*`
artifacts by default and do not overwrite the committed models. Read
[`ml/README.md`](ml/README.md) for schemas, the evaluation protocol, measured
results and limitations. Metrics describe one held-out split, not real-world
detection rates, and the scores are not calibrated probabilities.

---

## API summary

All JSON responses use one envelope:

```json
{ "success": true, "data": { }, "meta": { } }
```

```json
{ "success": false, "error": { "code": "invalid_url", "message": "…" } }
```

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | No | Service, database and capability status |
| `POST` | `/api/auth/register` | No | Create an account and receive a token |
| `POST` | `/api/auth/login` | No | Sign in |
| `GET` | `/api/auth/me` | Yes | Current user |
| `POST` | `/api/auth/logout` | Optional | Audit-only logout; client discards the token |
| `POST` | `/api/scan/url` | Optional | Analyze a URL |
| `POST` | `/api/scan/email` | Optional | Analyze an email/message |
| `POST` | `/api/scan/image` | Optional | Analyze an uploaded image |
| `GET` | `/api/analysis/<scan_id>` | Optional | Full stored analysis |
| `GET` | `/api/scan/<scan_id>/status` | Optional | Scan status (synchronous scans complete before return) |
| `GET` | `/api/scan/<scan_id>/report.pdf` | Optional | Download the scan report |
| `GET` | `/api/history` | Yes | Paginated scan history |
| `DELETE` | `/api/history/<scan_id>` | Yes | Delete an owned scan |
| `GET` | `/api/dashboard/stats` | Yes | Verdict counts and averages |
| `GET` | `/api/dashboard/activity` | Yes | 14-day scan activity |
| `GET` | `/api/dashboard/categories` | Yes | Indicator category counts |
| `GET` | `/api/dashboard/overview` | Yes | Recent scans and community posts |
| `GET` | `/api/community/posts` | No | Community feed |
| `POST` | `/api/community/posts` | Yes | Create a post |
| `GET` | `/api/community/posts/<id>` | No | Post detail and comments |
| `POST` | `/api/community/posts/<id>/comments` | Yes | Add a comment |
| `POST` | `/api/community/posts/<id>/report` | Yes | Report a post |
| `DELETE` | `/api/community/posts/<id>` | Yes | Delete an owned post (admin: any) |
| `GET` | `/api/community/moderation/reports` | Admin | Open reports |
| `PATCH` | `/api/community/posts/<id>/moderation` | Admin | Remove or restore a post |
| `PATCH` | `/api/community/reports/<id>` | Admin | Resolve or dismiss a report |
| `POST` | `/api/complaints/generate` | Yes | Generate a local DRAFT PDF |
| `GET` | `/api/complaints` | Yes | List owned drafts |
| `GET` | `/api/complaints/<id>` | Yes | Draft details |
| `GET` | `/api/complaints/<id>/pdf` | Yes | Download a draft PDF |
| `GET` | `/api/profile` | Yes | Profile and counts |
| `PATCH` | `/api/profile` | Yes | Update display name/password |

Full request/response details are in [`docs/api.md`](docs/api.md).

**Scan access rule:** anonymous scans (`user_id = NULL`) can be read by anyone who knows the UUID. Scans saved to an account are readable only by their owner or an admin. Treat scan links as sensitive.

Rate limits are per-IP, in-process, sliding-window: auth 10/min, scans 20/min, community 20/min, complaints 10/min. They reset when the process restarts and are not shared across workers.

---

## Deployment

The repository is deployment-ready for **Render** (API) and **Vercel** (frontend):

- `render.yaml` - Render Blueprint: root `backend`, gunicorn on `wsgi:app`, one
  worker, health check `/api/health`, Python 3.14.10.
- `frontend/vercel.json` - Vite build, SPA rewrite, security headers.
- `frontend/.env.example` - `VITE_API_BASE` template.
- `docs/deployment.md` - full steps, environment variables, database options,
  size breakdown, free-tier limits and troubleshooting.

SQLite remains the local default, but it is **not durable on Render** because the
filesystem is ephemeral. Use managed PostgreSQL (`DATABASE_URL`) for a hosted
instance; Neon is the recommended free option. SQLite is still fine for local
development or a VPS with a persistent disk.

Quick path:

1. Create a Neon Postgres database and copy its pooled connection string.
2. Render → **New → Blueprint** → select the repo → enter `DATABASE_URL` and a
   temporary `CORS_ORIGINS` → deploy.
3. Vercel → import the repo → root directory `frontend` → set
   `VITE_API_BASE=https://<your-render-service>.onrender.com` → deploy.
4. Put the Vercel production domain into Render's `CORS_ORIGINS` and save.

See [`docs/deployment.md`](docs/deployment.md) for the exact commands and the
free-tier caveats (cold starts, RAM, ephemeral complaint PDFs).

---

## Testing and verification

Backend suite:

```powershell
.\.venv\Scripts\python.exe -m pytest backend/tests -q
```

Recorded result for this build:

```
82 passed in 15.08s
```

Frontend production build:

```powershell
cd frontend
npm run build
```

Recorded result: build succeeded (949.10 kB JS, 271.16 kB gzip; Vite emits a chunk-size warning only). No frontend unit/e2e test suite is included.

Manual browser smoke checks performed on this build covered: landing page, registration/login, theme switching, signed-in and anonymous URL scans, email scan, QR/image scan, all result tabs, dashboard charts, history, community post/share/detail, moderation queue, complaint prefill/generation/download, profile update, and scan-report PDF download. There is no automated browser test suite in the repository.

---

## Security and limitations

ThreatLens blocks private/loopback/link-local targets by default, revalidates every redirect hop, bounds timeouts and response sizes, does not forward credentials or arbitrary headers, and never persists uploaded images. Access control, rate limiting, input validation, safe rendering and audit logging are implemented.

It remains a small project, not a hardened security product. The important residuals:

- The JWT is stored in `localStorage`, so an XSS flaw would expose it. A strict CSP and httpOnly cookies would be stronger.
- The in-process rate limiter is per-worker and resets on restart.
- Scans are synchronous, not queued.
- Heuristic scores are uncalibrated and can produce false positives and false negatives.
- There is no external reputation/threat-intelligence provider and no malware sandbox.
- Browser analysis and OCR are optional and disabled by default.
- Community reports are unverified user content, not findings by ThreatLens.
- Complaint PDFs are drafts for the user to review and file themselves. **Nothing is submitted to cybercrime.gov.in or any authority.**

Read [`docs/security.md`](docs/security.md) and [`docs/limitations.md`](docs/limitations.md) before relying on any result. For cybercrime in India, the official portal is <https://cybercrime.gov.in/>. ThreatLens is not affiliated with it.

---

## Privacy

- Scanned images are processed in memory and not stored. Metadata, extracted text, decoded URLs and findings are stored.
- Scan text, URLs, findings and community content are stored in the configured
  database: SQLite locally, PostgreSQL when `DATABASE_URL` is set.
- Complaint drafts and their PDFs are stored locally under `backend/storage/complaints`.
- The only outbound network traffic is DNS resolution and fetching the URL being analyzed (plus optional Playwright/OCR model downloads if you enable them).
- No analytics, telemetry or third-party reputation calls are included.

---

## License and attribution

No license file is included. Treat this as a local project, not a redistributable product. The ThreatLens name, shield/lens logo and UI are original to this project. Third-party libraries retain their own licenses.
