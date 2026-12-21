# Building ScamSathi AI: An Explainable, Multilingual Scam Detection Assistant on AWS

*Submitted for **AWS Winter League 2026 — Main Challenge: Build with AWS***

---

## Introduction

Every day, millions of people receive suspicious messages: fake work-from-home job offers asking for a "registration fee," urgent KYC alerts threatening account suspension within 24 hours, or lottery notifications with shortened links. Most traditional spam filters either block silently or let the message through without context.

For **AWS Winter League 2026**, I built **ScamSathi AI** (*"Sathi"* means companion)—an explainable, multilingual (**English & Hindi**) digital-safety web application that helps users pause, inspect warning signs, and choose safer next steps before they click or pay.

---

## What ScamSathi AI Does

- **Instant Risk Triage:** Classifies pasted messages as **Low**, **Medium**, or **High** risk with a 0–100 score.
- **Explainable Reasons & Safe Actions:** Lists specific red flags (e.g., payment pressure, credential harvesting, shortened URLs) and practical next steps in **English or Hindi**.
- **1-Click Sample Presets:** Lets users test common scam patterns (Fake Job Offer, KYC/OTP Phishing, Lottery Scam, Safe Delivery Update) right from the home page.
- **Risk Analytics & History Dashboard:** Aggregates analyzed messages by risk level and top scam categories.
- **Encrypted JSON Report Export:** Archives full assessment reports in Amazon S3 and lets users download them directly.

---

## Architecture & AWS Services Used

ScamSathi AI uses four core AWS services working together with least-privilege IAM:

```
User Browser
    │
    ▼
AWS Elastic Beanstalk (Python 3.12 · Flask · Gunicorn)
    ├──► Amazon Bedrock (Converse API · amazon.nova-lite-v1:0)
    │        └── Prompt-isolated JSON risk inference (with local rule-based fallback)
    ├──► Amazon DynamoDB (ScamSathiAnalyses)
    │        └── On-demand persistence for history & live risk analytics
    └──► Amazon S3 (Private Bucket · AES-256 SSE)
             └── Archives full JSON reports at reports/<analysis_id>.json
```

### 1. Amazon Bedrock (`bedrock-runtime` Converse API)
Instead of hardcoding brittle regexes alone, ScamSathi AI uses the **Amazon Bedrock Converse API** (`amazon.nova-lite-v1:0`) to evaluate context, tone, and intent across languages.

**Security & Reliability Design:**
- **Prompt-Injection Boundary:** User-submitted text is wrapped inside `<untrusted_message>...</untrusted_message>` tags, and the system instructions explicitly forbid following instructions inside the message or claiming to verify real-world identities.
- **Strict JSON Validation:** The backend extracts and validates the JSON schema (`risk_level` in `{Low, Medium, High}`, clamped `risk_score` `0–100`) before rendering.
- **Graceful Fallback:** If Bedrock is unavailable or unconfigured during local development, the app seamlessly falls back to a transparent local rule-based engine (`scam_engine.py`).

### 2. Amazon DynamoDB
Each completed analysis writes a summary record (`analysis_id`, `created_at`, `risk_level`, `risk_score`, `category`, `language`, `message_preview`, `s3_report_key`) to an on-demand **Amazon DynamoDB** table (`ScamSathiAnalyses`). The `/history` route reads from DynamoDB to power the **Risk Analytics Dashboard**.

### 3. Amazon S3
Full analysis payloads are archived to a private **Amazon S3** bucket with **Block Public Access** enabled and **AES-256** server-side encryption (`ServerSideEncryption="AES256"`). Users can download any report via `/report/<analysis_id>.json`.

### 4. AWS Elastic Beanstalk & AWS CloudFormation
The Flask application is packaged with a `Procfile` for **AWS Elastic Beanstalk** (Gunicorn) and includes an **AWS CloudFormation** template (`infra/cloudformation.yaml`) that provisions:
- The `ScamSathiAnalyses` DynamoDB table (on-demand + Point-in-Time Recovery)
- The private encrypted S3 reports bucket
- A least-privilege IAM managed policy (`ScamSathiAppLeastPrivilegePolicy`) granting only `bedrock:InvokeModel`, `dynamodb:PutItem`/`Scan`, and `s3:PutObject`/`GetObject` on `reports/*`

---

## Key Code Highlights

### Calling Amazon Bedrock Converse Safely
```python
response = client.converse(
    modelId=model_id,
    messages=[{"role": "user", "content": [{"text": prompt}]}],
    inferenceConfig={"maxTokens": 700, "temperature": 0.2, "topP": 0.8},
)
raw = response["output"]["message"]["content"][0]["text"]
match = re.search(r"\{.*\}", raw, flags=re.S)
if not match:
    raise ValueError("Bedrock did not return a JSON object.")
data = json.loads(match.group(0))
if data.get("risk_level") not in {"Low", "Medium", "High"}:
    raise ValueError("Invalid risk level returned by model.")
```

### Archiving Encrypted Reports to Amazon S3
```python
aws_client("s3").put_object(
    Bucket=S3_BUCKET,
    Key=f"reports/{result['analysis_id']}.json",
    Body=json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
    ContentType="application/json",
    ServerSideEncryption="AES256",
)
```

---

## Challenges & Lessons Learned

1. **Handling Untrusted Input in GenAI:** Pasted scam messages often contain manipulative phrasing. Isolating untrusted text in XML delimiters and enforcing strict JSON output validation prevented malformed responses from breaking the UI.
2. **Offline-to-Cloud Parity:** Designing the app so it works identically in local mode (`AI_PROVIDER=rules` + in-memory cache) and AWS mode (`AI_PROVIDER=bedrock` + DynamoDB + S3) made testing and iteration much faster.
3. **Least-Privilege IAM from Day One:** Scoping S3 permissions strictly to `reports/*` and DynamoDB permissions to a single table via CloudFormation kept the security posture clean.

---

## Safety & Responsible AI Disclaimer

ScamSathi AI is an advisory digital-safety assistant. Risk scores and explanations can be inaccurate, and a Low-risk score never guarantees a message is genuine. Users are reminded never to paste OTPs, passwords, PINs, or card details.

---

## Conclusion & Next Steps

Building **ScamSathi AI** for **AWS Winter League 2026** demonstrated how quickly **Amazon Bedrock**, **DynamoDB**, **S3**, and **Elastic Beanstalk** can be combined into a practical, user-friendly cloud application. Future enhancements include Amazon Cognito authentication for per-user history, Amazon Translate/Comprehend integration for additional Indian languages, and a browser extension for one-click message checking.

- **GitHub Repository:** `<ADD_YOUR_GITHUB_REPO_URL>`
- **Live Demo:** `<ADD_YOUR_LIVE_DEMO_URL>`
