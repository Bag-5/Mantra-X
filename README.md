# Mantra-X

**Design and Implementation of a Hybrid E-mail Phishing Detection System Combining Supervised Machine Learning with Large Language Model Analysis for SME Staff**

Mantra-X is a web application that helps non-technical staff at small and medium-sized
enterprises decide whether an e-mail is a phishing attempt. Paste an e-mail (with its
headers if you have them) and Mantra-X returns a verdict, a 0–100 risk score, the red
flags it found, a plain-English explanation and a recommended action.

It has two ways to work:

- **Manual check** — paste any suspicious e-mail (or use one of the built-in samples) and
  run all three layers on demand.
- **Mailbox monitor** — connect staff Gmail inboxes with read-only Google OAuth. A
  background scanner picks up new mail, triages every message with the fast local layers
  and sends only suspicious messages through the AI and VirusTotal layers. Results appear
  in a monitored-inbox dashboard with the same full analysis view.

Every analysis is the product of **three independent layers**:

| Layer | What it does | Technology |
|---|---|---|
| 1. Supervised ML baseline | Scores the e-mail text as phishing / legitimate | TF-IDF + Logistic Regression (scikit-learn), trained on 43,277 labelled e-mails |
| 2. AI analysis | Explains the verdict, extracts red flags, recommends an action | Large language model via OpenRouter (`nvidia/nemotron-3.5-super-vl:free`, fallback `nvidia/nemotron-3.5-lightning:free`) |
| 3. Threat intelligence | Reputation of links, sender and reply-to domains | VirusTotal API v3 |

**How the final score is computed**

```
base risk  = 0.35 × (ML phishing probability × 100) + 0.65 × (AI risk score)
final risk = clamp(base risk + VirusTotal boost, 0, 100)
             VirusTotal boost: +25 if any domain is flagged malicious, +12 if suspicious
verdict    = phishing (≥ 65) · suspicious (35–64) · legitimate (< 35)
```

If the AI layer is unavailable the baseline carries the verdict on its own (and the UI
says so); a VirusTotal rate-limit never blocks a result.

## Quick start

```bash
cd Main/Mantra-X

# 1. Python environment
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt      # Windows
# source .venv/bin/activate && pip install -r requirements.txt    # macOS / Linux

# 2. Configuration — copy the template and add your keys
copy .env.example .env        # Windows  (cp on macOS/Linux)

# 3. Train the ML baseline (optional: models/baseline.pkl is already included)
.venv/Scripts/python.exe scripts/train_baseline.py

# 4. Run
.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8123
```

Open **http://localhost:8123** — interactive API docs are at `/docs`. Use `localhost`
(not `127.0.0.1`) when connecting a Gmail mailbox, because the OAuth redirect URI is
registered for `http://localhost:8123/auth/google/callback`.

The UI ships with a **System / Light / Dark** theme switcher in the header. The choice is
saved in `localStorage` (`mantra-x-theme`), "System" follows `prefers-color-scheme` live,
and the page applies the resolved theme before first paint so there is no flash.
For screenshots or sharing you can force a theme with `?theme=light|dark|system`.

### `.env` keys

| Variable | Purpose |
|---|---|
| `OPENROUTER_API_KEY` | AI layer (required for AI analysis) |
| `OPENROUTER_MODEL_PRIMARY` | default `nvidia/nemotron-3.5-super-vl:free` |
| `OPENROUTER_MODEL_FALLBACK` | default `nvidia/nemotron-3.5-lightning:free` |
| `OPENROUTER_MODEL_TERTIARY` | optional paid model if both free ones fail |
| `VIRUSTOTAL_API_KEY` | threat-intelligence layer |
| `VIRUSTOTAL_MAX_DOMAINS` | max domains looked up per e-mail (default 3) |
| `GOOGLE_CLIENT_ID` | Google OAuth client ID (mailbox monitor) |
| `GOOGLE_CLIENT_SECRET` | Google OAuth client secret (also derives the token-encryption key if `TOKEN_ENCRYPTION_KEY` is unset) |
| `GOOGLE_REDIRECT_URI` | must match the Google console exactly: `http://localhost:8123/auth/google/callback` |
| `APP_PUBLIC_URL` | where the browser is sent after OAuth (default `http://localhost:8123`) |
| `TOKEN_ENCRYPTION_KEY` | optional dedicated Fernet key for stored refresh tokens |
| `GMAIL_POLL_ENABLED` | automatic background polling on/off (default `true`) |
| `GMAIL_POLL_INTERVAL_SECONDS` | auto-poll interval (default `300`) |
| `GMAIL_INITIAL_LOOKBACK_DAYS` | how far back a newly connected mailbox is first scanned (default `7`) |
| `GMAIL_MAX_MESSAGES_PER_SCAN` | batch cap per scan (default `20`) |
| `GMAIL_AI_ML_THRESHOLD` | ML phishing probability at which a scanned message always gets AI + VirusTotal (default `0.30`) |
| `DATABASE_PATH` | SQLite file (default `data/mantra_x.db`) |

## Project structure

```
Mantra-X/
├─ app/
│  ├─ main.py            FastAPI routes, OAuth connect flow, monitor API, static hosting
│  ├─ pipeline.py        shared analysis pipeline (manual = all layers; monitor = triaged)
│  ├─ config.py          .env loading, model chain, Gmail settings, timeouts
│  ├─ schemas.py         pydantic request/response models
│  ├─ indicators.py      e-mail parsing, URL/domain extraction, rule-based indicators
│  ├─ ml_baseline.py     loads models/baseline.pkl, returns label + probability
│  ├─ ai_analyzer.py     OpenRouter client: structured JSON, primary → fallback
│  ├─ threat_intel.py    VirusTotal lookups, rate window, caching, graceful fallback
│  ├─ google_oauth.py    Google consent URL, state, token exchange/refresh, Fernet encryption
│  ├─ gmail_client.py    Gmail API list/get, message → e-mail text conversion
│  ├─ scanner.py         background poll loop, per-mailbox scan tasks, progress state
│  ├─ db.py              SQLite: analyses, VirusTotal cache, mailboxes, scanned e-mails
│  └─ samples.py         six built-in demo e-mails
├─ static/               index.html · style.css · app.js  (no build step, no CDN)
├─ scripts/
│  ├─ train_baseline.py  dataset build, model comparison, metrics.json
│  └─ smoke_test.py      runs every sample through the live API
├─ models/               baseline.pkl · metrics.json
├─ data/                 raw corpora (data/raw), cleaned dataset, mantra_x.db
├─ .env.example
└─ requirements.txt
```

## API

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Single-page UI |
| `GET` | `/api/health` | Layer status: ML model, AI models, VirusTotal |
| `GET` | `/api/samples` | Built-in demo e-mails |
| `POST` | `/api/analyze` | `{ "email_text": "..." }` → full analysis (saved to history) |
| `GET` | `/api/history?limit=30` | Recent analyses (summary rows) |
| `GET` | `/api/history/{id}` | One saved analysis (full result) |
| `DELETE` | `/api/history/{id}` | Delete one analysis |
| `DELETE` | `/api/history` | Clear manual analyses |
| `GET` | `/api/stats` | Counts per verdict and average risk (manual analyses) |
| `GET` | `/auth/google/start` | Starts the Google OAuth consent flow |
| `GET` | `/auth/google/callback` | OAuth redirect target: stores the mailbox and starts a scan |
| `GET` | `/api/mailboxes` | Connected mailboxes with scan progress and counts |
| `POST` | `/api/mailboxes/{id}/scan` | Start a background scan for one mailbox |
| `DELETE` | `/api/mailboxes/{id}` | Disconnect a mailbox and remove its monitored e-mails |
| `GET` | `/api/scanned?verdict=&mailbox_id=&limit=` | Monitored e-mails (summary rows) |
| `GET` | `/api/scanned/{id}` | Full analysis for one monitored e-mail |

## Staff mailbox monitor (Gmail OAuth)

**Google Cloud setup (once):** create a project, enable the **Gmail API**, configure the
OAuth consent screen (*External*, *Testing*) and add the staff Gmail addresses as **test
users**, then create an OAuth client of type **Web application** with redirect URI
`http://localhost:8123/auth/google/callback`. Paste the client ID and secret into `.env`.

**How a scan works**

1. Staff click **Connect Gmail** on the Monitor tab → Google sign-in → read-only consent
   (`gmail.readonly`). The refresh token is stored encrypted (Fernet) in SQLite.
2. A scan starts immediately, then a background loop checks every `GMAIL_POLL_INTERVAL_SECONDS`
   (plus a manual **Scan now** button). The first scan looks back `GMAIL_INITIAL_LOOKBACK_DAYS`.
3. Each new message is converted to e-mail text and triaged:
   - **Fast path (most mail):** rule-based indicators + ML baseline only. No AI or
     VirusTotal call is spent; the UI marks the row *Fast path*.
   - **Deep path:** messages with ML phishing probability ≥ `GMAIL_AI_ML_THRESHOLD`, any
     high-severity indicator, or two medium indicators with non-trivial ML score get the
     full AI + VirusTotal analysis (marked *AI + VT*).
4. Results are stored in `scanned_emails` (linked to their analysis) and shown in the
   **Monitored inbox** list. Click any row to open the full verdict, red flags,
   explanation, indicators and VirusTotal report in a detail dialog.

Scans run one mailbox at a time so a group of mailboxes cannot exhaust the free
OpenRouter/VirusTotal quotas at once. Each message is stored once per mailbox (Gmail
message ID is unique per mailbox), so overlap between scans never duplicates rows.

**Google limits to know**

- While the Cloud app is in **Testing** mode, refresh tokens expire after **7 days** and
  only added test users (max 100) can connect. The mailbox card shows **Reconnect** when a
  token is no longer valid; click Connect Gmail again with the same account.
- `gmail.readonly` is a restricted scope: public production use needs Google verification
  and a security assessment. That is future work; for the project demo, test users are enough.
- Gmail API usage itself is free; polling a handful of inboxes is far below the per-user
  quota.

## ML baseline results

Dataset: 43,277 e-mails (20,996 phishing / 22,281 legitimate) built from the Enron,
SpamAssassin, Ling, Nazario and Nigerian-Fraud corpora; 80/20 stratified split;
TF-IDF (1–2 grams, 60k features) with text capped at 6,000 characters.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| **TF-IDF + Logistic Regression** (selected) | **0.9881** | 0.9835 | 0.9921 | **0.9878** | 0.9989 |
| TF-IDF + Multinomial Naive Bayes | 0.9824 | 0.9872 | 0.9764 | 0.9818 | 0.9981 |

Full figures (confusion matrices, dataset breakdown, top features) are in
`models/metrics.json`.

## Notes and limitations

- **AI latency:** both Nemotron models are reasoning models; Mantra-X requests
  `reasoning: {effort: "low"}` and a 2,500-token budget so a reply lands in roughly
  15–25 seconds on the free tier.
- **VirusTotal free tier:** about 4 lookups per minute and 500 per day. Mantra-X
  caps lookups per e-mail, skips well-known domains, caches reports in SQLite for
  24 h and reports "unavailable" instead of failing when the window is exhausted.
- **Privacy:** pasted text and monitored e-mail text are sent to OpenRouter; extracted
  domains are sent to VirusTotal. Gmail access is read-only and the stored refresh token
  is encrypted. For the monitor, only add mailboxes you are allowed to scan (your own or
  test accounts).
- **Scope:** Mantra-X is a second-opinion tool for staff, not a mail gateway. In the
  monitor it reads Gmail with `gmail.readonly` and never sends, deletes, labels or
  quarantines messages, and it does not inspect attachment contents.
