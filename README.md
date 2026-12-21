# 🛡️ ScamSathi AI — Explainable Multilingual Scam Detection on AWS

> **AWS Winter League 2026 — Main Challenge: Build with AWS**  
> *Think before you trust. Detect Smart. Stay Safe. Trust Wisely.*

**ScamSathi AI** is a full-stack, explainable, multilingual (**English, Hindi & Telugu**) digital-safety web application and Chrome/Edge extension built with **Flask** and powered by **Amazon Bedrock**, **Amazon Textract**, **Amazon DynamoDB**, **Amazon S3**, **Amazon SNS**, **Amazon CloudWatch**, and **AWS Elastic Beanstalk**.

---

## 1. Key Features

### Core & Multilingual AI (Stage 1)
- **Amazon Bedrock Converse (`amazon.nova-lite-v1:0`) + Local Fallback:** Returns Low / Medium / High risk level, 0–100 score, plain-language reasons, and practical next steps.
- **English, Hindi & Telugu Support:** Full summaries, explanations, and safe actions in all three languages.

### Real-World Scam Detectors (Stage 2)
- **Screenshot, PDF & Certificate Scanner (`/scan-document`):** Upload `.pdf`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.txt`, or `.eml` files (up to 5 MB). Uses `pypdf` for text PDFs and **Amazon Bedrock Multimodal / Amazon Textract** for images and scanned PDFs.
- **URL Safety Checker (`/check-url`):** Flags shortened URLs, raw IP hosts, Punycode (`xn--`), suspicious TLDs, `@` obfuscation, unencrypted `http://`, and brand-impersonation domains.
- **Fake Job Offer & UPI Scam Detectors:** Detects upfront registration/kit fees, Telegram/WhatsApp HR patterns, free-email domains on official letters, and UPI collect/PIN traps.
- **Real-World Indicator Extraction:** Automatically extracts URLs, emails, UPI IDs, and phone numbers from any analyzed message or document.

### Usability, Intelligence & Evidence (Stage 3 & 4)
- **User Accounts & Personal History (`/register`, `/login`, `/account`, `/history`):** Salted password hashing, user-scoped analysis history, and personal risk analytics.
- **Trusted Family Alerts (`/alert-family/<id>`):** Save trusted contacts and warn parents/elders via **Amazon SNS**, **WhatsApp**, **Email**, or **Copy Alert**.
- **PDF Evidence Report Generator (`/report/<id>.pdf` & `.json`):** Generates downloadable PDF evidence reports containing the redacted message, risk score, flagged reasons, extracted indicators, and `1930` reporting steps.
- **Emergency Reporting Guide (`/emergency`):** Interactive "Golden Hour" checklist for India's **1930** helpline, **cybercrime.gov.in**, and **Sanchar Saathi (Chakshu)**.
- **Voice Scam Analysis (`/voice-scan`):** Live browser speech-to-text dictation and transcript analysis for *Digital Arrest*, fake CBI/police, and customs scams.
- **Scam Intelligence Dashboard (`/intelligence` & `/api/intelligence`):** Live anonymized telemetry showing top scam categories, frequent red-flag patterns, and channel/language trends (zero PII).
- **Cyber Awareness Trainer (`/trainer`):** Interactive 5-scenario *Safe vs. Scam* simulator.
- **Chrome / Edge Browser Extension (`browser_extension/`):** Manifest V3 extension with right-click context menus and popup scanner calling `/api/analyze` and `/api/check-url`.

### Security & Observability
- **Rate Limiting (`429`), CSRF Protection (`403`), Secure Cookies & Security Headers** (`security.py`).
- **Malware-Safe File Handling:** Magic-byte signature verification and strictly in-memory processing.
- **Secret Redaction:** Automatically masks OTPs, PINs, CVVs, passwords, and card numbers before storage.
- **System Health Monitoring (`/health`, `/architecture`):** Tracks latency (`X-Response-Time-Ms`), request counts, Bedrock failures, and app errors via **Amazon CloudWatch** (`monitoring.py`).

---

## 2. AWS Services Architecture

| AWS Service | Purpose |
|---|---|
| **AWS Elastic Beanstalk** | Hosts the Python 3.12 Flask + Gunicorn application (`Procfile`, `.ebextensions/`) |
| **Amazon Bedrock** | Converse API (`amazon.nova-lite-v1:0`) for text & multimodal image analysis |
| **Amazon Textract** | OCR text extraction for scanned PDFs and images |
| **Amazon DynamoDB** | `ScamSathiAnalyses` & `ScamSathiUsers` on-demand NoSQL tables |
| **Amazon S3** | Private, AES-256 encrypted JSON report archiving (`reports/<id>.json`) |
| **Amazon SNS** | Publishes Trusted Family Alerts to subscribed contacts |
| **Amazon CloudWatch** | Streams EB logs and records custom latency/error/Bedrock metrics |
| **AWS IAM & CloudFormation** | Provisions resources and least-privilege `ScamSathiAppLeastPrivilegePolicy` (`infra/cloudformation.yaml`) |

---

## 3. Local Setup & Testing

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

Open **`http://127.0.0.1:5000`**.  
Run the full automated test suite (**27 tests**):
```powershell
python -m unittest discover -s tests -v
```

---

## 4. Deploy to AWS

1. **Provision Infrastructure (DynamoDB, S3, IAM):**
   ```bash
   aws cloudformation deploy --template-file infra/cloudformation.yaml --stack-name scamsathi-ai-infra --capabilities CAPABILITY_NAMED_IAM
   ```
2. **Enable Amazon Bedrock:** Enable `amazon.nova-lite-v1:0` in the Bedrock console in your region.
3. **Deploy to Elastic Beanstalk:** Use `eb deploy` or upload a ZIP (excluding `venv/`, `.env`, `__pycache__/`) in the Elastic Beanstalk Console and set `DYNAMODB_TABLE`, `DYNAMODB_USERS_TABLE`, `S3_BUCKET`, and `FLASK_SECRET_KEY`.
