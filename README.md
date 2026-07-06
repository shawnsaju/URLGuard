# 🛡️ URLGuard — Advanced AI-Powered URL Threat Intelligence Platform

> **Detect malicious URLs instantly using Machine Learning + real-time Threat Intelligence.**
> Built with Django REST Framework + React + scikit-learn + Levenshtein + python-whois.

![Tech Stack](https://img.shields.io/badge/Django-4.2-green?style=flat-square)
![ML](https://img.shields.io/badge/scikit--learn-LogisticRegression-orange?style=flat-square)
![Frontend](https://img.shields.io/badge/React-Vite-61DAFB?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.9+-blue?style=flat-square)
![Levenshtein](https://img.shields.io/badge/Typosquatting-Levenshtein-purple?style=flat-square)
![WHOIS](https://img.shields.io/badge/Domain_Age-python--whois-yellow?style=flat-square)

---

## ⚡ Quick Setup

> Get URLGuard running locally in under 5 minutes.

### Prerequisites

| Tool | Minimum Version | Check |
|------|----------------|-------|
| Python | 3.9+ | `python --version` |
| Node.js | 18+ | `node --version` |
| Git | any | `git --version` |

---

### 1 — Clone the repository

```powershell
git clone https://github.com/<your-username>/URLGuard.git
cd URLGuard
```

---

### 2 — Create the backend environment file

The `.env` file is **not** included in the repo (it is gitignored). Create it manually:

```powershell
# From the URLGuard/ root:
Copy-Item backend\.env.example backend\.env   # if an example exists, OR
```

Or create `backend/.env` with this content:

```env
SECRET_KEY=django-insecure-change-this-to-a-random-secret-key
DEBUG=True
ALLOWED_HOSTS=*
```

> **Tip:** For production, generate a real secret key with:
> `python -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"`

---

### 3 — Run the app

#### Option A — One-Click Script ✅ (Recommended)

```powershell
# From URLGuard/ — runs everything automatically
.\start.ps1
```

This script will:
1. Create and activate the Python virtual environment
2. Install all backend dependencies (`requirements.txt`)
3. Train the ML model (first run, ~5 s)
4. Apply Django database migrations
5. Start the Django API on `http://localhost:8000`
6. Install frontend packages and start Vite on `http://localhost:5173`
7. Open the browser automatically

---

#### Option B — Manual Setup

**Backend:**

```powershell
cd backend

# Create & activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Train the ML model (first run only)
python ml/generate_dataset.py
python ml/trainer.py

# Apply migrations & start Django
python manage.py migrate
python manage.py runserver 8000
```

**Frontend** (in a new terminal):

```powershell
cd frontend
npm install
npm run dev
```

---

### 4 — Open the app

| Service | URL |
|---------|-----|
| 🖥️ Frontend (React) | http://localhost:5173 |
| 🔌 Backend API | http://localhost:8000/api/ |

---

## 📋 Table of Contents

1. [Project Overview](#-project-overview)
2. [All Features](#-all-features)
3. [Architecture](#-architecture)
4. [Tech Stack](#-tech-stack)
5. [How to Run](#-how-to-run)
6. [ML Pipeline](#-ml-pipeline--technical-deep-dive)
7. [Threat Intelligence Module](#-threat-intelligence-module)
8. [API Reference](#-api-reference)
9. [Project Structure](#-project-structure)
10. [Feature Engineering](#-feature-engineering-15-url-signals)
11. [Whitelist & Blacklist](#-whitelist--blacklist)
12. [Typosquatting Algorithm](#-typosquatting-detection-algorithm)

---

## 🔍 Project Overview

URLGuard is a **cybersecurity-focused web application** that combines **Machine Learning** with real-time **Threat Intelligence** to analyze URLs for maliciousness — without relying solely on blacklists.

It extracts structural features from the URL for ML classification, and simultaneously runs a parallel intelligence pipeline to gather network, domain, and threat indicator data — giving a complete security picture of any URL.

### Key capabilities

| Category | Capability |
|---|---|
| ⚡ **Speed** | ML results in < 100ms, full intel in ~3–5s |
| 🧠 **ML Model** | Logistic Regression on 15 URL structural features |
| 🌐 **Network Intel** | IP address resolution, web server identification |
| 📅 **Domain Intel** | Domain age via WHOIS, registrar info |
| 🚫 **List Checks** | Hardcoded whitelist (30 domains) + blacklist (TLDs + keywords) |
| 🎭 **Typosquatting** | Levenshtein edit-distance comparison vs 50 popular brands |
| 🎣 **Phishing** | 15+ heuristic keyword and pattern checks |
| 🦠 **Malware** | File extension + payload keyword scanning |
| 📊 **Threat Score** | Composite 0–100 score from all signals combined |
| 📋 **Scan History** | All scans persisted to SQLite database |
| 🎨 **Premium Dark UI** | Glassmorphism, neon, animated threat score bar |

---

## ✨ All Features

### 1. 🧠 ML-Based URL Classification
The core engine. A scikit-learn **Logistic Regression** model trained on 2200 labeled URLs extracts 15 structural features (length, entropy, special characters, IP detection, suspicious keywords, etc.) and classifies the URL as **safe** or **malicious** with a confidence score.

### 2. 🎭 Typosquatting Detection
Detects when a URL is pretending to be a well-known brand by using **Levenshtein edit distance**:
- Compares the bare domain (e.g., `paypa1.com`) against a list of **50 popular brand domains**
- If the edit distance is ≤ 2 characters off from any brand → flagged as typosquatting
- Shows the impersonated target and exact distance (e.g., "Mimics: paypal.com — 1 character off")

**Examples caught:**
| Malicious Domain | Brand Mimicked | Distance |
|---|---|---|
| `paypa1.com` | `paypal.com` | 1 |
| `g00gle.com` | `google.com` | 2 |
| `netflixx.com` | `netflix.com` | 1 |
| `microsofl.com` | `microsoft.com` | 2 |

### 3. 🚫 Whitelist / Blacklist Check
A fast in-code list check (no external API required):

**Whitelist** — 30+ trusted domains that automatically lower the threat score:
- `google.com`, `github.com`, `microsoft.com`, `apple.com`, `amazon.com`, `paypal.com`, `linkedin.com`, `youtube.com`, `wikipedia.org`, `stackoverflow.com` + more

**Blacklist** — Two layers:
1. **Suspicious TLDs**: `.xyz`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.pw`, `.top`, `.click`, `.party`, `.download`, `.win`, `.loan`, `.stream` + more
2. **Keyword patterns**: `secure-login`, `account-verify`, `update-payment`, `confirm-identity`, `paypal-secure`, `apple-id-verify`, `netflix-account`, `micros0ft`, `g00gle` + more

### 4. 🌐 IP Address Resolution
Uses Python's built-in `socket.gethostbyname()` to resolve the URL's hostname to an IPv4 address. Displayed in the Threat Intel panel. If the domain itself IS an IP (phishing indicator), it is flagged separately.

### 5. 🖥️ Web Server Identification
Performs an HTTP `HEAD` request to the URL and extracts the `Server` response header. Reveals the web server software (e.g., `nginx/1.24.0`, `Apache/2.4`, `cloudflare`, `Microsoft-IIS`).

### 6. 📅 Domain Age
Uses `python-whois` to query the WHOIS registry for the domain's `creation_date`. Computes:
- **Domain Age in Days** — very new domains (< 30 days) are flagged as suspicious
- **Creation Date** (YYYY-MM-DD)
- **Registrar** name

Domains less than 30 days old add +15 to the Threat Score. Established domains (5+ years) slightly reduce it.

### 7. 🎣 Phishing Detection
Scans the URL for phishing indicators:
- Keyword presence: `login`, `signin`, `verify`, `secure`, `account`, `update`, `confirm`, `bank`, `password`, `billing`, `payment`, `invoice`, `suspended`, `unlock`
- IP address used as domain (no domain name)
- `@` symbol in URL (credential redirect trick)
- Abnormally long URL (> 200 characters)
- Excessive subdomain depth (> 3 levels)

### 8. 🦠 Malware & Virus Detection
Scans the URL for malware distribution indicators:
- Payload keywords: `download`, `install`, `setup`, `exe`, `payload`, `dropper`, `crack`, `keygen`, `patch`, `activator`, `exploit`, `backdoor`, `trojan`
- Dangerous file extensions: `.exe`, `.bat`, `.cmd`, `.msi`, `.dmg`, `.apk`, `.js`, `.vbs`, `.ps1`, `.jar`

### 9. 📊 Risk Score / Threat Score
Two complementary scores:

| Score | Source | Range | Description |
|---|---|---|---|
| **ML Risk Score** | Logistic Regression `P(malicious)` | 0–100 | Pure ML-based risk |
| **Threat Score** | Composite of all intelligence signals | 0–100 | Final overall threat level |

**Threat Score computation:**
```
Threat Score = ML Risk Score
  + 30  if blacklisted
  - 40  if whitelisted
  + 20  if typosquatting detected
  + 15  if phishing signals found
  + 15  if malware signals found
  + 15  if domain < 30 days old
  - 5   if domain > 5 years old
  + 10  if IP used as domain
  (clamped to 0–100)
```

**Threat Level thresholds:**
| Score | Level | Color |
|---|---|---|
| 0–24 | LOW | 🟢 Green |
| 25–49 | MEDIUM | 🟡 Yellow |
| 50–74 | HIGH | 🟠 Orange |
| 75–100 | CRITICAL | 🔴 Red |

---

## 🏗️ Architecture

```
Browser (React)  ←→  Django REST API  ←→  ML Predictor  +  Threat Intel
     ↕                    ↕                    ↕                  ↕
  Vite dev         SQLite (ScanHistory)   model.pkl         threat_intel.py
  server           Django ORM             Logistic          (IP, WHOIS,
                                          Regression        typosquatting,
                                                            whitelist/blacklist,
                                                            phishing, malware)
```

**Request flow:**

1. User pastes URL in React frontend
2. React sends `POST /api/check/` to Django REST API
3. Django calls `ml.predictor.predict_url(url)` → ML risk score + features
4. Django calls `checker.threat_intel.get_threat_intel(url)` → full intel dict
5. Composite Threat Score computed from ML + all intel signals
6. Result saved to SQLite via `ScanHistory` model
7. Full response returned to React
8. React renders: ResultCard + **ThreatIntelPanel** + FeatureBreakdown

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Web Framework** | Django 4.2 + DRF | REST API, ORM, admin panel |
| **ML Library** | scikit-learn | Logistic Regression, StandardScaler |
| **Data Processing** | Pandas, NumPy | Dataset loading, feature matrices |
| **Model Storage** | joblib | Serialize/deserialize model & scaler |
| **Frontend** | React 18 + Vite | UI framework + dev server |
| **HTTP Client** | Axios | API calls from React |
| **Routing** | React Router v6 | SPA navigation |
| **Database** | SQLite | Scan history persistence |
| **CORS** | django-cors-headers | Allow React dev server origin |
| **HTTP Requests** | requests | Web server HEAD request |
| **Domain Intel** | python-whois | WHOIS domain age lookup |
| **Typosquatting** | python-Levenshtein | Edit-distance brand comparison |
| **DNS** | socket (stdlib) | IP address resolution |

---

## 🚀 How to Run

### Option A — One-Click Script (Recommended)

```powershell
# From the URLGuard/ directory:
.\start.ps1
```

This script automatically:
1. Creates a Python virtual environment
2. Installs all dependencies (including new: requests, python-whois, python-Levenshtein)
3. Trains the ML model (first run only, ~5 seconds)
4. Runs Django migrations
5. Launches both servers in separate windows
6. Opens the browser at http://localhost:5173

---

### Option B — Manual Setup

#### Prerequisites

- Python 3.9+ (`python --version`)
- Node.js 18+ (`node --version`)

#### Step 1 — Backend Setup

```powershell
cd URLGuard/backend

# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install all dependencies (including threat intel packages)
pip install -r requirements.txt
```

#### Step 2 — Train the ML Model

```powershell
# Still in backend/ with venv activated:
python ml/generate_dataset.py
python ml/trainer.py
```

#### Step 3 — Start Django API

```powershell
python manage.py migrate
python manage.py runserver 8000
```

Backend available at: `http://localhost:8000/api/`

#### Step 4 — Start React Frontend

```powershell
cd URLGuard/frontend
npm install
npm run dev
```

Frontend available at: `http://localhost:5173`

---

## 🧠 ML Pipeline — Technical Deep Dive

### 1. Dataset

A **synthetic dataset** of 2200 labeled URLs generated by `ml/generate_dataset.py`:

| Class | Count | Patterns |
|---|---|---|
| **Benign (0)** | 1200 | Real domains (github.com, google.com), clean paths |
| **Malicious (1)** | 1000 | Phishing keywords, IP domains, @ tricks, deep subdomains |

### 2. Feature Extraction (`ml/feature_extractor.py`)

Each URL is parsed using Python's `urllib.parse.urlparse` and 15 features are extracted:

```python
features = {
    'url_length':    len(url),
    'domain_length': len(hostname),
    'path_length':   len(path + query),
    'num_dots':          url.count('.'),
    'num_hyphens':       url.count('-'),
    'num_underscores':   url.count('_'),
    'num_at':            url.count('@'),
    'num_special_chars': count('?=&%#'),
    'num_slashes':       url.count('/'),
    'has_ip_address':           is_ipv4_domain(hostname),
    'has_https':                scheme == 'https',
    'has_suspicious_keywords':  any(kw in url for kw in KWS),
    'num_subdomains': hostname.count('.') - 1,
    'path_depth':     len(path.split('/')),
    'token_entropy': shannon_entropy(hostname),
}
```

### 3. Model — Logistic Regression

```python
model = LogisticRegression(
    C=1.0,
    max_iter=1000,
    solver='lbfgs',
    class_weight='balanced',
    random_state=42,
)
```

### 4. Risk Score

```python
risk_score = int(round(P(malicious) * 100))
```

---

## 🔬 Threat Intelligence Module

File: `backend/checker/threat_intel.py`

This module runs **6 independent checks** and produces a unified intelligence dict:

### `resolve_ip(hostname)`
- Uses `socket.gethostbyname()`
- Returns IPv4 address or empty string if unresolvable
- Timeout: instant (system DNS cache)

### `get_web_server(url)`
- Fires an HTTP `HEAD` request (not GET — minimal bandwidth)
- Extracts `Server:` header (falls back to `X-Powered-By:`)
- Timeout: 6 seconds
- SSL verification disabled (to handle misconfigured certs)

### `get_domain_age(hostname)`
- Uses `python-whois` to query WHOIS registry
- Parses `creation_date` (handles both `datetime` and `date` objects, and list responses)
- Returns `days`, `creation_date` (YYYY-MM-DD), `registrar`
- Graceful fallback: returns `None` values if WHOIS is unavailable or times out

### `check_whitelist_blacklist(hostname, url)`
- **Whitelist**: exact match of hostname or bare domain against 30+ trusted domains
- **Blacklist Layer 1**: TLD suffix check against 20+ suspicious TLDs
- **Blacklist Layer 2**: substring search against 20+ known malicious URL patterns
- Returns: `is_whitelisted`, `is_blacklisted`, `blacklist_reason`

### `check_typosquatting(hostname)`
- Computes Levenshtein distance from bare domain to each of 50 popular brands
- Threshold: distance ≤ 2 → typosquatting detected
- Returns: `detected`, `target` (brand name), `distance`
- Exact matches (real brand domains) are skipped immediately

### `check_phishing_malware(url, hostname)`
- **Phishing**: 14 keyword checks, IP-as-domain check, @ symbol, long URL, deep subdomains
- **Malware**: 14 keyword checks + 10 dangerous file extension checks
- Returns: `phishing_detected`, `phishing_signals[]`, `malware_detected`, `malware_signals[]`

### `compute_threat_score(...)`
- Takes all signals + ML risk score and computes composite 0–100 score
- Applies additive/subtractive modifiers for each signal type
- Clamps final result to [0, 100]

---

## 📡 API Reference

### `POST /api/check/`

Check a URL for maliciousness.

**Request:**

```json
{ "url": "http://paypal-secure-verify.xyz/login?token=abc" }
```

**Response:**

```json
{
  "url": "http://paypal-secure-verify.xyz/login?token=abc",
  "label": "malicious",
  "confidence": 0.9234,
  "risk_score": 92,
  "features": {
    "url_length": 52,
    "domain_length": 28,
    "num_dots": 2,
    "has_ip_address": 0,
    "has_https": 0,
    "has_suspicious_keywords": 1,
    "token_entropy": 3.721,
    "..."
  },
  "scan_id": 42,
  "threat_intel": {
    "hostname": "paypal-secure-verify.xyz",
    "bare_domain": "paypal-secure-verify.xyz",
    "ip_address": "185.220.101.45",
    "web_server": "nginx/1.18.0",
    "domain_age_days": 3,
    "domain_creation_date": "2026-06-27",
    "registrar": "NameCheap, Inc.",
    "is_whitelisted": false,
    "is_blacklisted": true,
    "blacklist_reason": "Suspicious TLD: .xyz",
    "typosquatting_detected": true,
    "typosquatting_target": "paypal.com",
    "typosquatting_distance": 2,
    "phishing_detected": true,
    "phishing_signals": ["login", "verify", "secure", "account"],
    "malware_detected": false,
    "malware_signals": [],
    "threat_score": 97
  }
}
```

---

### `GET /api/history/`

Returns last 50 scan records with all threat intel fields.

---

### `GET /api/stats/`

Aggregate scan statistics.

```json
{
  "total_scans": 42,
  "malicious_count": 18,
  "safe_count": 24,
  "malicious_rate": 42.9,
  "recent": [...]
}
```

---

## 📁 Project Structure

```
URLGuard/
├── start.ps1                  # One-click startup script
├── README.md                  # This file
│
├── backend/                   # Django REST API + ML + Threat Intel
│   ├── manage.py
│   ├── requirements.txt       # Includes: requests, python-whois, python-Levenshtein
│   ├── db.sqlite3             # (auto-created)
│   │
│   ├── urlguard/              # Django project config
│   │   ├── settings.py
│   │   ├── urls.py
│   │   └── wsgi.py
│   │
│   ├── checker/               # Main Django app
│   │   ├── models.py          # ScanHistory model (with all intel fields)
│   │   ├── views.py           # API views (check, history, stats)
│   │   ├── serializers.py     # DRF serializers
│   │   ├── urls.py            # API URL patterns
│   │   ├── admin.py           # Django admin registration
│   │   └── threat_intel.py   # 🆕 Threat Intelligence Module
│   │
│   └── ml/                    # Machine Learning module
│       ├── feature_extractor.py
│       ├── trainer.py
│       ├── predictor.py
│       ├── generate_dataset.py
│       ├── model.pkl
│       ├── scaler.pkl
│       └── data/urldata.csv
│
└── frontend/                  # React + Vite SPA
    ├── index.html
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── main.jsx
        ├── App.jsx
        ├── index.css          # Dark cyber theme + ThreatIntelPanel styles
        ├── services/
        │   └── api.js         # Axios API calls (30s timeout)
        └── components/
            ├── Navbar.jsx
            ├── URLScanner.jsx        # Main scan form + animation
            ├── ResultCard.jsx        # ML verdict + animated gauge
            ├── ThreatIntelPanel.jsx  # 🆕 Full threat intelligence display
            ├── FeatureBreakdown.jsx  # Collapsible ML feature table
            └── ScanHistory.jsx       # History page + stats
```

---

## 🔬 Feature Engineering: 15 URL Signals

| Feature | Type | Malicious Indicator |
|---|---|---|
| `url_length` | Int | > 100 chars |
| `domain_length` | Int | > 30 chars |
| `path_length` | Int | Very long paths |
| `num_dots` | Int | > 5 dots |
| `num_hyphens` | Int | > 3 hyphens |
| `num_underscores` | Int | > 2 underscores |
| `num_at` | Int | Any `@` (always suspicious) |
| `num_special_chars` | Int | > 6 special chars |
| `num_slashes` | Int | > 6 slashes |
| `has_ip_address` | Bool | True = suspicious |
| `has_https` | Bool | False = warning |
| `has_suspicious_keywords` | Bool | True = suspicious |
| `num_subdomains` | Int | > 3 levels |
| `path_depth` | Int | > 5 segments |
| `token_entropy` | Float | > 3.8 = random domain |

---

## 🚫 Whitelist & Blacklist

### Whitelist (trusted domains — auto-reduce threat score)

```
google.com, github.com, microsoft.com, apple.com, amazon.com,
facebook.com, twitter.com, x.com, linkedin.com, youtube.com,
wikipedia.org, stackoverflow.com, reddit.com, netflix.com,
paypal.com, dropbox.com, zoom.us, slack.com, adobe.com,
cloudflare.com, aws.amazon.com, portal.azure.com,
accounts.google.com, mail.google.com, drive.google.com,
docs.google.com, npmjs.com, pypi.org
```

### Blacklist — Suspicious TLDs

```
.xyz .tk .ml .ga .cf .gq .pw .top .click .link .work
.party .download .win .accountant .loan .trade .date
.racing .review .stream .gdn .faith .science .cricket
```

### Blacklist — Keyword Patterns

```
secure-login, account-verify, update-payment, confirm-identity,
verify-account, reset-password-now, suspended-account, free-prize,
paypal-secure, apple-id-verify, netflix-account, amazon-prize,
microsoft-alert, 0ffice365, micros0ft, g00gle, paypa1,
wellsfargo, bankofamerica-secure, chase-bank-verify
```

---

## 🎭 Typosquatting Detection Algorithm

```
1. Extract bare domain from URL  (e.g., "paypa1.com")
2. Check if it's an exact match in brand list → skip (not typosquatting)
3. For each of 50 popular brands:
   a. Compute Levenshtein edit distance(bare_domain, brand)
   b. Track minimum distance + corresponding brand
4. If min_distance ≤ 2:
   → flag as typosquatting
   → report target brand + exact distance
5. Otherwise: no typosquatting detected
```

**Levenshtein Distance Examples:**
- `paypa1.com` vs `paypal.com` → distance 1 (1 substitution)
- `micros0ft.com` vs `microsoft.com` → distance 1 (1 substitution)
- `netflixx.com` vs `netflix.com` → distance 1 (1 insertion)
- `g00gle.com` vs `google.com` → distance 2 (2 substitutions)

**50 Popular Brands Checked:**
`google.com, gmail.com, youtube.com, facebook.com, instagram.com, twitter.com, x.com, microsoft.com, office365.com, outlook.com, hotmail.com, apple.com, icloud.com, amazon.com, paypal.com, ebay.com, netflix.com, spotify.com, github.com, gitlab.com, linkedin.com, reddit.com, dropbox.com, zoom.us, wellsfargo.com, chase.com, bankofamerica.com, citibank.com, coinbase.com, binance.com, blockchain.com, walmart.com, target.com, adobe.com, slack.com, whatsapp.com, telegram.org, wikipedia.org, stackoverflow.com` + more

---

_URLGuard — Built for the intersection of Cybersecurity and Machine Learning._
