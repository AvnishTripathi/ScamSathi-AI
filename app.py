import json
import os
import re
import time
import uuid
from collections import Counter
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv
from flask import Flask, Response, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from document_scanner import (
    analyze_image_with_bedrock,
    analyze_url_safety,
    extract_indicators,
    extract_text_from_pdf_bytes,
    extract_text_with_textract,
)
from evidence_pdf import generate_evidence_pdf
from monitoring import SystemHealthMonitor
from scam_engine import analyze_with_rules, analyze_with_bedrock
from security import (
    SlidingWindowRateLimiter,
    generate_csrf_token,
    redact_sensitive_secrets,
    validate_file_magic,
    verify_csrf_token,
)

load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "change-this-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit
HTTPS_ONLY = os.getenv("HTTPS_ONLY", "false").lower() == "true"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = HTTPS_ONLY
app.config["CSRF_ENABLED"] = True
app.config["RATE_LIMIT_ENABLED"] = True

rate_limiter = SlidingWindowRateLimiter()

AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")
BEDROCK_MODEL_ID = os.getenv("BEDROCK_MODEL_ID", "amazon.nova-lite-v1:0")
DYNAMODB_TABLE = os.getenv("DYNAMODB_TABLE", "")
DYNAMODB_USERS_TABLE = os.getenv("DYNAMODB_USERS_TABLE", "")
S3_BUCKET = os.getenv("S3_BUCKET", "")
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "")
AI_PROVIDER = os.getenv("AI_PROVIDER", "rules").lower()
USE_TEXTRACT = os.getenv("USE_TEXTRACT", "false").lower() == "true"
ENABLE_CLOUDWATCH = os.getenv("ENABLE_CLOUDWATCH", "false").lower() == "true"
CLOUDWATCH_NAMESPACE = os.getenv("CLOUDWATCH_NAMESPACE", "ScamSathiAI")

health_monitor = SystemHealthMonitor(
    namespace=CLOUDWATCH_NAMESPACE,
    enabled=ENABLE_CLOUDWATCH,
    region=AWS_REGION,
)

ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".webp", ".txt", ".eml"}

LOCAL_HISTORY = []
LOCAL_USERS = {}
MAX_LOCAL_HISTORY = 50


def aws_client(service):
    return boto3.client(service, region_name=AWS_REGION)


def aws_status():
    return {
        "bedrock": {
            "enabled": AI_PROVIDER == "bedrock",
            "mode": "Amazon Bedrock Converse" if AI_PROVIDER == "bedrock" else "Local Rule-Based Fallback",
            "model_id": BEDROCK_MODEL_ID,
            "region": AWS_REGION,
        },
        "dynamodb": {
            "enabled": bool(DYNAMODB_TABLE),
            "table": DYNAMODB_TABLE or "Not configured (using local session cache)",
        },
        "s3": {
            "enabled": bool(S3_BUCKET),
            "bucket": S3_BUCKET or "Not configured (local JSON export enabled)",
        },
        "sns": {
            "enabled": bool(SNS_TOPIC_ARN),
            "topic": SNS_TOPIC_ARN or "Not configured (WhatsApp / Copy Alert enabled)",
        },
    }


def get_user(email):
    key = (email or "").strip().lower()
    if not key:
        return None
    if DYNAMODB_USERS_TABLE:
        try:
            table = boto3.resource("dynamodb", region_name=AWS_REGION).Table(DYNAMODB_USERS_TABLE)
            resp = table.get_item(Key={"email": key})
            if "Item" in resp:
                return resp["Item"]
        except (BotoCoreError, ClientError) as exc:
            app.logger.warning("DynamoDB user read failed: %s", exc)
    return LOCAL_USERS.get(key)


def save_user(user_obj):
    key = user_obj["email"].strip().lower()
    LOCAL_USERS[key] = user_obj
    if DYNAMODB_USERS_TABLE:
        try:
            table = boto3.resource("dynamodb", region_name=AWS_REGION).Table(DYNAMODB_USERS_TABLE)
            table.put_item(Item=user_obj)
        except (BotoCoreError, ClientError) as exc:
            app.logger.warning("DynamoDB user save failed: %s", exc)


def current_user():
    email = session.get("user_email")
    return get_user(email) if email else None


@app.context_processor
def inject_user():
    return {
        "current_user": current_user(),
        "csrf_token": lambda: generate_csrf_token(session),
    }


@app.before_request
def enforce_security_policies():
    g.request_start = time.perf_counter()
    # 1. Rate limiting
    if app.config.get("RATE_LIMIT_ENABLED", True) and not (app.config.get("TESTING") and not app.config.get("FORCE_RATE_LIMIT_IN_TESTS")):
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local").split(",")[0].strip()
        if request.path in {"/login", "/register"} and request.method == "POST":
            allowed, retry = rate_limiter.is_allowed(f"auth:{ip}", limit=10, window_seconds=60)
            if not allowed:
                return jsonify({"error": "Too many authentication attempts. Please wait."}), 429, {"Retry-After": str(retry)}
        elif request.path in {"/analyze", "/scan-document", "/check-url", "/voice-scan", "/api/analyze", "/api/check-url"} and request.method == "POST":
            allowed, retry = rate_limiter.is_allowed(f"api:{ip}", limit=30, window_seconds=60)
            if not allowed:
                return jsonify({"error": "Rate limit exceeded. Please slow down."}), 429, {"Retry-After": str(retry)}

    # 2. CSRF verification on HTML form POSTs (stateless /api/* JSON endpoints are exempt)
    if request.method == "POST" and not request.path.startswith("/api/"):
        if app.config.get("CSRF_ENABLED", True):
            token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not verify_csrf_token(session, token):
                return jsonify({"error": "Invalid or missing CSRF token."}), 403


@app.after_request
def add_security_headers(response):
    start = getattr(g, "request_start", None)
    if start is not None and not request.path.startswith("/static"):
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        health_monitor.record_request(request.path, elapsed_ms)
        response.headers["X-Response-Time-Ms"] = f"{elapsed_ms:.2f}"

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if HTTPS_ONLY:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.errorhandler(500)
def handle_internal_error(exc):
    health_monitor.record_error()
    app.logger.exception("Unhandled application error: %s", exc)
    return jsonify({"error": "Internal server error"}), 500


def compute_analytics(items):
    total = len(items)
    risk_counts = Counter(item.get("risk_level", "Low") for item in items)
    lang_counts = Counter(item.get("language", "English") for item in items)
    cat_counts = Counter(item.get("category", "General message") for item in items)

    def pct(count):
        return round((count / total) * 100) if total else 0

    avg_score = round(sum(int(item.get("risk_score", 0)) for item in items) / total) if total else 0
    doc_counts = Counter(item.get("doc_type", "Message / SMS") for item in items)

    pattern_counter = Counter()
    for item in items:
        for reason in item.get("reasons", []):
            tag = reason.split(":", 1)[0].split("(", 1)[0].strip()
            if tag and not tag.startswith("No common"):
                pattern_counter[tag] += 1

    top_cats = [
        {"name": name, "count": count, "pct": pct(count)}
        for name, count in cat_counts.most_common(6)
    ]
    top_patterns = [
        {"name": name, "count": count, "pct": pct(count)}
        for name, count in pattern_counter.most_common(6)
    ]
    anonymized_feed = [
        {
            "risk_level": item.get("risk_level", "Low"),
            "risk_score": int(item.get("risk_score", 0)),
            "category": item.get("category", "General message"),
            "doc_type": item.get("doc_type", "Message / SMS"),
            "language": item.get("language", "English"),
            "created_at": str(item.get("created_at", ""))[:19].replace("T", " "),
        }
        for item in items[:8]
    ]

    return {
        "total": total,
        "avg_score": avg_score,
        "high": risk_counts.get("High", 0),
        "medium": risk_counts.get("Medium", 0),
        "low": risk_counts.get("Low", 0),
        "high_pct": pct(risk_counts.get("High", 0)),
        "medium_pct": pct(risk_counts.get("Medium", 0)),
        "low_pct": pct(risk_counts.get("Low", 0)),
        "languages": dict(lang_counts),
        "doc_types": dict(doc_counts),
        "top_categories": cat_counts.most_common(4),
        "top_category_bars": top_cats,
        "top_patterns": top_patterns,
        "anonymized_feed": anonymized_feed,
    }


def save_history(result):
    LOCAL_HISTORY.insert(0, dict(result))
    del LOCAL_HISTORY[MAX_LOCAL_HISTORY:]

    if not DYNAMODB_TABLE:
        return
    try:
        table = boto3.resource("dynamodb", region_name=AWS_REGION).Table(DYNAMODB_TABLE)
        table.put_item(Item={
            "analysis_id": result["analysis_id"],
            "user_id": result.get("user_id") or "guest",
            "created_at": result["created_at"],
            "risk_level": result["risk_level"],
            "risk_score": int(result.get("risk_score", 0)),
            "category": result["category"],
            "language": result["language"],
            "message_preview": result["message"][:180],
            "summary": result["summary"][:500],
            "s3_report_key": result.get("s3_report_key") or "",
        })
    except (BotoCoreError, ClientError) as exc:
        app.logger.warning("DynamoDB history save failed: %s", exc)


def load_history(limit=20, user_id=None):
    def filter_items(items):
        if user_id:
            return [item for item in items if item.get("user_id") == user_id]
        return items

    if not DYNAMODB_TABLE:
        items = filter_items(LOCAL_HISTORY)[:limit]
        return [
            {
                "analysis_id": item["analysis_id"],
                "user_id": item.get("user_id", "guest"),
                "created_at": item["created_at"],
                "risk_level": item["risk_level"],
                "risk_score": item.get("risk_score", 0),
                "category": item["category"],
                "doc_type": item.get("doc_type", "Message / SMS"),
                "language": item["language"],
                "reasons": item.get("reasons", []),
                "message_preview": item["message"][:180],
                "summary": item["summary"][:500],
                "s3_report_key": item.get("s3_report_key", ""),
            }
            for item in items
        ]
    try:
        table = boto3.resource("dynamodb", region_name=AWS_REGION).Table(DYNAMODB_TABLE)
        response = table.scan(Limit=max(limit, 50))
        items = filter_items(response.get("Items", []))
        return sorted(items, key=lambda item: item.get("created_at", ""), reverse=True)[:limit]
    except (BotoCoreError, ClientError) as exc:
        app.logger.warning("DynamoDB history read failed: %s", exc)
        return filter_items(LOCAL_HISTORY)[:limit]

def upload_report(result):
    if not S3_BUCKET:
        return None
    key = f"reports/{result['analysis_id']}.json"
    try:
        aws_client("s3").put_object(
            Bucket=S3_BUCKET,
            Key=key,
            Body=json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )
        return key
    except (BotoCoreError, ClientError) as exc:
        app.logger.warning("S3 report upload failed: %s", exc)
        return None

@app.route("/")
def index():
    user = current_user()
    uid = user["email"] if user else None
    return render_template("index.html", history=load_history(8, user_id=uid), status=aws_status())

def finalize_and_store_result(result, message, language, doc_type="Message / SMS", source_filename=None):
    user = current_user()
    safe_message = redact_sensitive_secrets(message)
    result.update({
        "analysis_id": str(uuid.uuid4()),
        "user_id": user["email"] if user else "guest",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "message": safe_message,
        "language": language,
        "doc_type": doc_type,
        "source_filename": source_filename,
        "indicators": extract_indicators(safe_message),
    })
    result["s3_report_key"] = upload_report(result)
    save_history(result)
    return result


@app.post("/analyze")
def analyze():
    message = (request.form.get("message") or "").strip()
    language = request.form.get("language", "English")
    doc_type = request.form.get("doc_type", "Message / SMS")
    if len(message) < 8:
        flash("Please enter a message with at least 8 characters.", "warning")
        return redirect(url_for("index"))
    if len(message) > 5000:
        flash("Please keep the message under 5,000 characters.", "warning")
        return redirect(url_for("index"))

    use_bedrock = AI_PROVIDER == "bedrock"
    try:
        if use_bedrock:
            result = analyze_with_bedrock(message, language, AWS_REGION, BEDROCK_MODEL_ID)
            health_monitor.record_bedrock_call(failed=False)
        else:
            result = analyze_with_rules(message, language, doc_type)
    except (BotoCoreError, ClientError, ValueError, KeyError, IndexError) as exc:
        health_monitor.record_bedrock_call(failed=True)
        app.logger.exception("Bedrock analysis failed")
        result = analyze_with_rules(message, language, doc_type)
        result["provider_note"] = "Amazon Bedrock was unavailable; a local rule-based fallback was used."
        app.logger.warning("Bedrock error: %s", exc)

    finalize_and_store_result(result, message, language, doc_type=doc_type)
    return render_template("result.html", result=result, status=aws_status())


@app.post("/scan-document")
def scan_document():
    uploaded = request.files.get("document")
    language = request.form.get("language", "English")
    doc_type = request.form.get("doc_type", "Certificate / Credential")

    if not uploaded or not uploaded.filename:
        flash("Please select a PDF, image, or text file to scan.", "warning")
        return redirect(url_for("index"))

    filename = secure_filename(uploaded.filename)
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        flash("Unsupported file type. Upload PDF, PNG, JPG, WEBP, TXT, or EML.", "warning")
        return redirect(url_for("index"))

    file_bytes = uploaded.read()
    is_valid_magic, magic_err = validate_file_magic(file_bytes, ext)
    if not is_valid_magic:
        flash(f"Rejected unsafe or invalid file: {magic_err}", "warning")
        return redirect(url_for("index"))

    extracted_text = ""
    result = None

    if ext in {".txt", ".eml"}:
        extracted_text = file_bytes.decode("utf-8", errors="replace").strip()
    elif ext == ".pdf":
        try:
            extracted_text = extract_text_from_pdf_bytes(file_bytes)
        except Exception as exc:
            app.logger.warning("PDF parse failed: %s", exc)
            extracted_text = ""

        if not extracted_text and (USE_TEXTRACT or AI_PROVIDER == "bedrock"):
            try:
                extracted_text = extract_text_with_textract(file_bytes, AWS_REGION)
            except (BotoCoreError, ClientError) as exc:
                app.logger.warning("Textract PDF OCR failed: %s", exc)

        if not extracted_text:
            flash("No selectable text was found in this PDF. Enable Amazon Textract for scanned PDFs, or paste the text directly.", "warning")
            return redirect(url_for("index"))
    else:
        # Image upload (.png, .jpg, .jpeg, .webp)
        img_format = "jpeg" if ext in {".jpg", ".jpeg"} else ext.lstrip(".")
        if AI_PROVIDER == "bedrock":
            try:
                result = analyze_image_with_bedrock(
                    file_bytes, img_format, doc_type, language, AWS_REGION, BEDROCK_MODEL_ID
                )
                extracted_text = result.pop("extracted_text", "") or f"[Image analyzed: {filename}]"
            except (BotoCoreError, ClientError, ValueError, KeyError, IndexError) as exc:
                app.logger.warning("Bedrock multimodal image analysis failed: %s", exc)

        if result is None and (USE_TEXTRACT or AI_PROVIDER == "bedrock"):
            try:
                extracted_text = extract_text_with_textract(file_bytes, AWS_REGION)
            except (BotoCoreError, ClientError) as exc:
                app.logger.warning("Textract image OCR failed: %s", exc)

        if result is None and not extracted_text:
            flash("Image scanning requires Amazon Bedrock Multimodal or Amazon Textract. Configure AWS credentials or upload a text-based PDF/TXT file.", "warning")
            return redirect(url_for("index"))

    if result is None:
        trimmed = extracted_text[:5000]
        use_bedrock = AI_PROVIDER == "bedrock"
        try:
            result = analyze_with_bedrock(trimmed, language, AWS_REGION, BEDROCK_MODEL_ID) if use_bedrock else analyze_with_rules(trimmed, language, doc_type)
        except (BotoCoreError, ClientError, ValueError, KeyError, IndexError) as exc:
            app.logger.warning("Bedrock document analysis failed: %s", exc)
            result = analyze_with_rules(trimmed, language, doc_type)
            result["provider_note"] = "Amazon Bedrock was unavailable; local document checks were used."

    finalize_and_store_result(
        result,
        extracted_text[:5000],
        language,
        doc_type=doc_type,
        source_filename=filename,
    )
    return render_template("result.html", result=result, status=aws_status())


@app.post("/check-url")
def check_url():
    url_input = (request.form.get("url") or "").strip()
    language = request.form.get("language", "English")
    if len(url_input) < 4 or len(url_input) > 2000:
        flash("Please enter a valid URL (4 to 2,000 characters).", "warning")
        return redirect(url_for("index"))

    result = analyze_url_safety(url_input, language)
    finalize_and_store_result(result, url_input, language, doc_type="URL Safety Check")
    return render_template("result.html", result=result, status=aws_status())


@app.post("/voice-scan")
def voice_scan():
    transcript = (request.form.get("transcript") or "").strip()
    language = request.form.get("language", "English")
    if len(transcript) < 8 or len(transcript) > 5000:
        flash("Please record or paste a call transcript (8 to 5,000 characters).", "warning")
        return redirect(url_for("index"))

    use_bedrock = AI_PROVIDER == "bedrock"
    try:
        result = analyze_with_bedrock(transcript, language, AWS_REGION, BEDROCK_MODEL_ID) if use_bedrock else analyze_with_rules(transcript, language, doc_type="Voice Call Transcript")
    except (BotoCoreError, ClientError, ValueError, KeyError, IndexError) as exc:
        app.logger.warning("Bedrock voice analysis failed: %s", exc)
        result = analyze_with_rules(transcript, language, doc_type="Voice Call Transcript")
        result["provider_note"] = "Amazon Bedrock was unavailable; local voice-scam rules were used."

    finalize_and_store_result(result, transcript, language, doc_type="Voice Call Transcript")
    return render_template("result.html", result=result, status=aws_status())


SCAM_INTELLIGENCE_PROFILES = [
    {
        "title": "Digital Arrest & Fake Police / CBI Calls",
        "severity": "High",
        "vector": "Voice / Video Call",
        "indicators": ["Claims Aadhaar/SIM or parcel is linked to money laundering", "Demands you stay on Skype/WhatsApp video call", "Requests 'verification deposit' to clear your name"],
        "sample": "This is CBI Officer speaking. Your Aadhaar is linked to a narcotics parcel. You are under digital arrest; stay on video call and transfer security deposit immediately.",
    },
    {
        "title": "Advance-Fee Work-From-Home Job Scams",
        "severity": "High",
        "vector": "WhatsApp / Telegram / PDF",
        "indicators": ["Promises high daily payout with no interview", "Uses @gmail.com HR contacts on offer letters", "Charges registration, kit, or laptop fees"],
        "sample": "Work from home part time job with daily payout! Contact Telegram HR at hr.jobs@gmail.com and pay ₹999 kit fee immediately.",
    },
    {
        "title": "UPI Collect / QR Refund Traps",
        "severity": "High",
        "vector": "SMS / WhatsApp / Marketplace",
        "indicators": ["Asks you to enter UPI PIN or scan QR to receive money", "Sends fake cashback or scratch-card refund links"],
        "sample": "You received ₹2,500 cashback! Approve the UPI collect request and enter your UPI PIN to receive money now.",
    },
    {
        "title": "KYC Expiry & Lookalike Bank Phishing",
        "severity": "High",
        "vector": "SMS / URL",
        "indicators": ["24-hour account block threat", "Shortened URLs or unofficial .xyz/.top lookalike domains"],
        "sample": "URGENT: Your bank account will be blocked within 24 hours. Verify KYC at http://sbi-kyc-update.xyz/verify-account",
    },
]


@app.get("/intelligence")
def intelligence():
    items = load_history(100)
    return render_template(
        "intelligence.html",
        analytics=compute_analytics(items),
        profiles=SCAM_INTELLIGENCE_PROFILES,
        status=aws_status(),
    )


@app.get("/api/intelligence")
def api_intelligence():
    items = load_history(100)
    return jsonify({"anonymized": True, "telemetry": compute_analytics(items)})


@app.get("/trainer")
def trainer():
    return render_template("trainer.html")


@app.get("/extension")
def extension_page():
    return render_template("extension.html")


@app.route("/api/analyze", methods=["POST", "OPTIONS"])
def api_analyze():
    if request.method == "OPTIONS":
        resp = Response("", status=204)
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
        resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        return resp

    payload = request.get_json(silent=True) or {}
    message = (payload.get("message") or "").strip()
    language = payload.get("language", "English")
    if len(message) < 8 or len(message) > 5000:
        resp = jsonify({"error": "Message must be between 8 and 5,000 characters."})
        resp.status_code = 400
        resp.headers["Access-Control-Allow-Origin"] = "*"
        return resp

    use_bedrock = AI_PROVIDER == "bedrock"
    try:
        result = analyze_with_bedrock(message, language, AWS_REGION, BEDROCK_MODEL_ID) if use_bedrock else analyze_with_rules(message, language)
    except (BotoCoreError, ClientError, ValueError, KeyError, IndexError):
        result = analyze_with_rules(message, language)

    finalize_and_store_result(result, message, language, doc_type="Browser Extension")
    resp = jsonify(result)
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@app.route("/api/check-url", methods=["POST", "OPTIONS"])
def api_check_url():
    if request.method == "OPTIONS":
        resp = Response("", status=204)
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
        resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        return resp

    payload = request.get_json(silent=True) or {}
    url_input = (payload.get("url") or "").strip()
    language = payload.get("language", "English")
    if len(url_input) < 4 or len(url_input) > 2000:
        resp = jsonify({"error": "URL must be between 4 and 2,000 characters."})
        resp.status_code = 400
        resp.headers["Access-Control-Allow-Origin"] = "*"
        return resp

    result = analyze_url_safety(url_input, language)
    finalize_and_store_result(result, url_input, language, doc_type="Browser Extension URL")
    resp = jsonify(result)
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp

@app.get("/history")
def history():
    user = current_user()
    uid = user["email"] if user else None
    items = load_history(100, user_id=uid)
    return render_template("history.html", history=items, analytics=compute_analytics(items), status=aws_status())


@app.get("/emergency")
def emergency():
    return render_template("emergency.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        if not name or "@" not in email or len(password) < 8:
            flash("Enter your name, a valid email, and a password of at least 8 characters.", "warning")
            return render_template("auth.html", mode="register")
        if get_user(email):
            flash("An account with this email already exists. Please sign in.", "warning")
            return redirect(url_for("login"))
        save_user({
            "email": email,
            "name": name,
            "password_hash": generate_password_hash(password),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "family_contacts": [],
        })
        session["user_email"] = email
        flash(f"Welcome to ScamSathi AI, {name}!", "success")
        return redirect(url_for("account"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        user = get_user(email)
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email or password.", "warning")
            return render_template("auth.html", mode="login")
        session["user_email"] = email
        flash(f"Signed in as {user['name']}.", "success")
        return redirect(url_for("index"))
    return render_template("auth.html", mode="login")


@app.get("/logout")
def logout():
    session.pop("user_email", None)
    flash("You have been signed out.", "info")
    return redirect(url_for("index"))


@app.route("/account", methods=["GET", "POST"])
def account():
    user = current_user()
    if not user:
        flash("Please sign in to manage your account and family protection contacts.", "warning")
        return redirect(url_for("login"))

    if request.method == "POST":
        action = request.form.get("action", "add_contact")
        contacts = list(user.get("family_contacts", []))
        if action == "add_contact":
            cname = (request.form.get("contact_name") or "").strip()
            relation = (request.form.get("relation") or "Family").strip()
            channel = (request.form.get("contact_channel") or "").strip()
            if not cname or not channel:
                flash("Please enter both a contact name and phone/email.", "warning")
            else:
                contacts.append({
                    "id": str(uuid.uuid4())[:8],
                    "name": cname,
                    "relation": relation,
                    "channel": channel,
                })
                user["family_contacts"] = contacts[:10]
                save_user(user)
                flash(f"Added {cname} ({relation}) to your Family Protection Alerts.", "success")
        elif action == "remove_contact":
            cid = request.form.get("contact_id", "")
            user["family_contacts"] = [c for c in contacts if c.get("id") != cid]
            save_user(user)
            flash("Contact removed.", "info")
        return redirect(url_for("account"))

    user_history = load_history(10, user_id=user["email"])
    return render_template("account.html", user=user, history=user_history, status=aws_status())


@app.post("/alert-family/<analysis_id>")
def alert_family(analysis_id):
    user = current_user()
    item = next((x for x in LOCAL_HISTORY if x.get("analysis_id") == analysis_id), None)
    if not item:
        flash("Analysis record not found in current session.", "warning")
        return redirect(url_for("index"))

    contacts = user.get("family_contacts", []) if user else []
    selected_id = request.form.get("contact_id", "")
    custom_target = (request.form.get("custom_contact") or "").strip()
    chosen = next((c for c in contacts if c.get("id") == selected_id), None)

    target_label = (
        f"{chosen['name']} ({chosen['relation']} - {chosen['channel']})"
        if chosen
        else (custom_target or (", ".join(c["name"] for c in contacts[:3]) if contacts else "Trusted Contact"))
    )

    alert_text = (
        f"ScamSathi AI Trusted Family Alert for {target_label} ({item['risk_level']} Risk - {item['category']}): "
        f"{item['summary']} Please do not click links, share OTPs, or send money."
    )

    sns_sent = False
    if SNS_TOPIC_ARN:
        try:
            aws_client("sns").publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject=f"ScamSathi Family Alert: {item['risk_level']} Risk Detected",
                Message=alert_text,
            )
            sns_sent = True
        except (BotoCoreError, ClientError) as exc:
            app.logger.warning("SNS family alert failed: %s", exc)

    if sns_sent:
        flash(f"Trusted Family Alert sent to {target_label} via Amazon SNS!", "success")
    else:
        flash(f"Trusted Family Alert prepared for {target_label}. Use WhatsApp, Email, or Copy Alert to share immediately.", "info")

    return render_template("result.html", result=item, status=aws_status())

@app.get("/architecture")
def architecture():
    return render_template("architecture.html", status=aws_status(), metrics=health_monitor.snapshot())

@app.get("/report/<analysis_id>.json")
def download_report(analysis_id):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", analysis_id):
        return jsonify({"error": "Invalid analysis ID"}), 400

    if S3_BUCKET:
        key = f"reports/{analysis_id}.json"
        try:
            obj = aws_client("s3").get_object(Bucket=S3_BUCKET, Key=key)
            body = obj["Body"].read().decode("utf-8")
            return Response(
                body,
                mimetype="application/json",
                headers={"Content-Disposition": f"attachment; filename=scamsathi-{analysis_id}.json"},
            )
        except (BotoCoreError, ClientError) as exc:
            app.logger.warning("S3 report fetch failed: %s", exc)

    for item in LOCAL_HISTORY:
        if item["analysis_id"] == analysis_id:
            return Response(
                json.dumps(item, ensure_ascii=False, indent=2),
                mimetype="application/json",
                headers={"Content-Disposition": f"attachment; filename=scamsathi-{analysis_id}.json"},
            )

    return jsonify({"error": "Report not found"}), 404


@app.get("/report/<analysis_id>.pdf")
def download_pdf_report(analysis_id):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", analysis_id):
        return jsonify({"error": "Invalid analysis ID"}), 400

    report_data = None
    if S3_BUCKET:
        key = f"reports/{analysis_id}.json"
        try:
            obj = aws_client("s3").get_object(Bucket=S3_BUCKET, Key=key)
            report_data = json.loads(obj["Body"].read().decode("utf-8"))
        except (BotoCoreError, ClientError, ValueError) as exc:
            app.logger.warning("S3 report fetch for PDF failed: %s", exc)

    if report_data is None:
        report_data = next((item for item in LOCAL_HISTORY if item.get("analysis_id") == analysis_id), None)

    if report_data is None:
        return jsonify({"error": "Report not found"}), 404

    pdf_bytes = generate_evidence_pdf(report_data)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=scamsathi-evidence-{analysis_id}.pdf"},
    )

@app.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "app": "ScamSathi AI",
        "services": aws_status(),
        "metrics": health_monitor.snapshot(),
    })

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
