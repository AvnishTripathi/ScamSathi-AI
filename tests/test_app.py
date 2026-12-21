import io
import json
import unittest
from unittest.mock import MagicMock, patch

import app as app_module
from document_scanner import extract_indicators
from scam_engine import analyze_with_bedrock, analyze_with_rules


class ScamSathiTestCase(unittest.TestCase):
    def setUp(self):
        app_module.LOCAL_HISTORY.clear()
        app_module.LOCAL_USERS.clear()
        app_module.rate_limiter.clear()
        app_module.health_monitor.reset()
        app_module.app.config["TESTING"] = True
        app_module.app.config["CSRF_ENABLED"] = False
        app_module.app.config["FORCE_RATE_LIMIT_IN_TESTS"] = False
        self.client = app_module.app.test_client()

    def test_rules_high_risk_english(self):
        msg = "Congratulations! Pay registration fee via UPI immediately at http://bit.ly/fake-job to claim your prize!"
        result = analyze_with_rules(msg, "English")
        self.assertEqual(result["risk_level"], "High")
        self.assertGreaterEqual(result["risk_score"], 55)
        self.assertTrue(len(result["reasons"]) >= 2)
        self.assertEqual(result["provider"], "Local rule-based checks")

    def test_rules_hindi_output(self):
        msg = "URGENT: Share your OTP immediately or your account will be blocked."
        result = analyze_with_rules(msg, "Hindi")
        self.assertIn("OTP", result["safe_actions"][0])
        self.assertIn("स्थानीय जाँच", result["explanation"])

    def test_rules_telugu_output(self):
        msg = "URGENT: Share your OTP immediately or your account will be blocked."
        result = analyze_with_rules(msg, "Telugu")
        self.assertIn("OTP", result["safe_actions"][0])
        self.assertIn("స్థానిక తనిఖీ", result["explanation"])

    def test_rules_low_risk(self):
        msg = "Your package #AWL2026 is scheduled for delivery tomorrow between 10 AM and 2 PM."
        result = analyze_with_rules(msg, "English")
        self.assertEqual(result["risk_level"], "Low")
        self.assertLess(result["risk_score"], 25)

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["app"], "ScamSathi AI")
        self.assertIn("services", data)

    def test_pages_render(self):
        for route in ["/", "/history", "/architecture"]:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200)

    def test_analyze_validation_short_message(self):
        resp = self.client.post("/analyze", data={"message": "hi", "language": "English"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"at least 8 characters", resp.data)

    def test_analyze_and_download_json_report(self):
        resp = self.client.post(
            "/analyze",
            data={
                "message": "Congratulations! You are selected for a job. Pay ₹999 registration fee via UPI immediately to receive your joining letter http://bit.ly/demo",
                "language": "English",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Your assessment", resp.data)
        self.assertEqual(len(app_module.LOCAL_HISTORY), 1)

        analysis_id = app_module.LOCAL_HISTORY[0]["analysis_id"]
        report_resp = self.client.get(f"/report/{analysis_id}.json")
        self.assertEqual(report_resp.status_code, 200)
        report_data = json.loads(report_resp.data.decode("utf-8"))
        self.assertEqual(report_data["analysis_id"], analysis_id)
        self.assertEqual(report_data["risk_level"], "High")

    def test_invalid_report_id(self):
        resp = self.client.get("/report/not-a-uuid.json")
        self.assertEqual(resp.status_code, 400)

    @patch("scam_engine.boto3.client")
    def test_bedrock_converse_mock(self, mock_boto_client):
        mock_client = MagicMock()
        mock_client.converse.return_value = {
            "output": {
                "message": {
                    "content": [
                        {
                            "text": json.dumps({
                                "risk_level": "High",
                                "risk_score": 88,
                                "category": "Advance-Fee Job Scam",
                                "summary": "Requests an upfront fee for a job offer. This is a strong indicator of fraud.",
                                "reasons": ["Requests ₹999 registration fee", "Uses shortened URL"],
                                "safe_actions": ["Do not pay any fee", "Verify via official company site"],
                                "explanation": "Legitimate employers do not charge registration fees.",
                            })
                        }
                    ]
                }
            }
        }
        mock_boto_client.return_value = mock_client

        result = analyze_with_bedrock("Pay 999 for job", "English", "ap-south-1", "amazon.nova-lite-v1:0")
        self.assertEqual(result["risk_level"], "High")
        self.assertEqual(result["risk_score"], 88)
        self.assertIn("Amazon Bedrock", result["provider"])

    def test_extract_indicators(self):
        text = "Contact hr.scam@gmail.com or pay via scammer@ybl or visit http://bit.ly/verify-now or call +91 9876543210"
        ind = extract_indicators(text)
        self.assertEqual(ind["upi_ids"], ["scammer@ybl"])
        self.assertEqual(ind["free_emails"], ["hr.scam@gmail.com"])
        self.assertEqual(ind["phones"], ["+91 9876543210"])
        self.assertTrue(len(ind["urls"]) == 1 and ind["urls"][0]["flags"])

    def test_scan_document_txt_certificate(self):
        content = b"Certificate of Internship. Pay registration fee via UPI scam@ybl. Contact verify@gmail.com http://bit.ly/cert-99"
        resp = self.client.post(
            "/scan-document",
            data={
                "document": (io.BytesIO(content), "offer_certificate.txt"),
                "doc_type": "Certificate / Credential",
                "language": "English",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"offer_certificate.txt", resp.data)
        self.assertIn(b"scam@ybl", resp.data)

    def test_check_url_phishing_and_safe(self):
        resp_bad = self.client.post(
            "/check-url",
            data={"url": "http://sbi-kyc-update.xyz/verify-account", "language": "English"},
        )
        self.assertEqual(resp_bad.status_code, 200)
        self.assertIn(b"High", resp_bad.data)
        self.assertIn(b"URL Safety Check", resp_bad.data)

        resp_ok = self.client.post(
            "/check-url",
            data={"url": "https://amazon.in", "language": "Telugu"},
        )
        self.assertEqual(resp_ok.status_code, 200)
        self.assertIn(b"Low", resp_ok.data)

    def test_fake_job_and_upi_scam_detection(self):
        job_res = analyze_with_rules(
            "Work from home part time job with daily payout! Contact Telegram HR at hr.jobs@gmail.com and pay kit fee immediately.",
            "English",
            doc_type="Job Offer Letter",
        )
        self.assertEqual(job_res["risk_level"], "High")

        upi_res = analyze_with_rules(
            "Approve collect request and enter UPI PIN to receive money cashback immediately.",
            "English",
        )
        self.assertEqual(upi_res["risk_level"], "High")

    def test_emergency_page(self):
        resp = self.client.get("/emergency")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"1930", resp.data)
        self.assertIn(b"cybercrime.gov.in", resp.data)

    def test_user_account_and_family_alerts(self):
        reg = self.client.post(
            "/register",
            data={"name": "Aarav", "email": "aarav@example.com", "password": "secret123"},
            follow_redirects=True,
        )
        self.assertEqual(reg.status_code, 200)
        self.assertIn(b"Aarav", reg.data)

        add_contact = self.client.post(
            "/account",
            data={
                "action": "add_contact",
                "contact_name": "Mom",
                "relation": "Parent",
                "contact_channel": "+91 9876543210",
            },
            follow_redirects=True,
        )
        self.assertEqual(add_contact.status_code, 200)
        self.assertIn(b"Mom", add_contact.data)

        self.client.post(
            "/analyze",
            data={
                "message": "URGENT: Pay registration fee via UPI immediately at http://bit.ly/demo-job",
                "language": "English",
            },
        )
        self.assertEqual(len(app_module.LOCAL_HISTORY), 1)
        self.assertEqual(app_module.LOCAL_HISTORY[0]["user_id"], "aarav@example.com")

        aid = app_module.LOCAL_HISTORY[0]["analysis_id"]
        cid = app_module.LOCAL_USERS["aarav@example.com"]["family_contacts"][0]["id"]
        alert_resp = self.client.post(f"/alert-family/{aid}", data={"contact_id": cid})
        self.assertEqual(alert_resp.status_code, 200)
        self.assertIn(b"Mom", alert_resp.data)

    def test_stage4_pages_and_voice_scan(self):
        for route in ["/intelligence", "/trainer", "/extension"]:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200)

        voice_resp = self.client.post(
            "/voice-scan",
            data={
                "transcript": "This is CBI Officer speaking. Your Aadhaar is misused for narcotics parcel. You are under digital arrest; stay on video call and pay deposit immediately.",
                "language": "English",
            },
        )
        self.assertEqual(voice_resp.status_code, 200)
        self.assertIn(b"High", voice_resp.data)

    def test_browser_extension_apis(self):
        api_msg = self.client.post(
            "/api/analyze",
            json={"message": "Pay registration fee via UPI immediately at http://bit.ly/job", "language": "English"},
        )
        self.assertEqual(api_msg.status_code, 200)
        self.assertIn(api_msg.get_json()["risk_level"], {"Medium", "High"})

        api_url = self.client.post(
            "/api/check-url",
            json={"url": "http://sbi-kyc-update.xyz/login", "language": "English"},
        )
        self.assertEqual(api_url.status_code, 200)
        self.assertEqual(api_url.get_json()["risk_level"], "High")

    def test_csrf_protection(self):
        app_module.app.config["CSRF_ENABLED"] = True
        blocked = self.client.post("/analyze", data={"message": "Pay registration fee immediately!", "language": "English"})
        self.assertEqual(blocked.status_code, 403)

        page = self.client.get("/")
        import re
        match = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
        self.assertIsNotNone(match)
        token = match.group(1).decode("utf-8")

        allowed = self.client.post(
            "/analyze",
            data={"csrf_token": token, "message": "Pay registration fee immediately!", "language": "English"},
        )
        self.assertEqual(allowed.status_code, 200)

    def test_rate_limiting_429(self):
        app_module.app.config["FORCE_RATE_LIMIT_IN_TESTS"] = True
        for _ in range(10):
            resp = self.client.post("/login", data={"email": "x@example.com", "password": "wrongpassword"})
            self.assertEqual(resp.status_code, 200)
        limited = self.client.post("/login", data={"email": "x@example.com", "password": "wrongpassword"})
        self.assertEqual(limited.status_code, 429)

    def test_magic_byte_malware_rejection(self):
        fake_pdf = b"MZ\x90\x00This is a disguised Windows executable"
        resp = self.client.post(
            "/scan-document",
            data={"document": (io.BytesIO(fake_pdf), "malicious.pdf"), "doc_type": "Certificate / Credential"},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Invalid PDF signature", resp.data)
        self.assertEqual(len(app_module.LOCAL_HISTORY), 0)

    def test_secret_redaction_no_otp_or_pin_stored(self):
        self.client.post(
            "/analyze",
            data={
                "message": "URGENT: Your OTP is 482910 and UPI PIN is 9988 for card 4111 2222 3333 4444.",
                "language": "English",
            },
        )
        stored = app_module.LOCAL_HISTORY[0]["message"]
        self.assertNotIn("482910", stored)
        self.assertNotIn("9988", stored)
        self.assertNotIn("4111", stored)
        self.assertIn("[REDACTED-SECRET]", stored)
        self.assertIn("[REDACTED-CARD]", stored)

    def test_security_headers_and_cookie_flags(self):
        resp = self.client.get("/")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertTrue(app_module.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(app_module.app.config["SESSION_COOKIE_SAMESITE"], "Lax")

    def test_intelligence_dashboard_anonymized(self):
        self.client.post(
            "/analyze",
            data={
                "message": "Congratulations! You are selected for a job. Pay ₹999 registration fee via UPI immediately http://bit.ly/job",
                "language": "English",
            },
        )
        intel_page = self.client.get("/intelligence")
        self.assertEqual(intel_page.status_code, 200)
        self.assertIn(b"Top detected categories", intel_page.data)
        self.assertIn(b"Most common red-flag signals", intel_page.data)

        intel_api = self.client.get("/api/intelligence")
        self.assertEqual(intel_api.status_code, 200)
        payload = intel_api.get_json()
        self.assertTrue(payload["anonymized"])
        telemetry = payload["telemetry"]
        self.assertEqual(telemetry["total"], 1)
        self.assertTrue(len(telemetry["top_category_bars"]) >= 1)
        self.assertTrue(len(telemetry["top_patterns"]) >= 1)
        feed_item = telemetry["anonymized_feed"][0]
        self.assertNotIn("user_id", feed_item)
        self.assertNotIn("message", feed_item)

    def test_evidence_pdf_report_download(self):
        self.client.post(
            "/analyze",
            data={
                "message": "Congratulations! Pay ₹999 registration fee via UPI scammer@ybl at http://bit.ly/job",
                "language": "English",
            },
        )
        aid = app_module.LOCAL_HISTORY[0]["analysis_id"]
        pdf_resp = self.client.get(f"/report/{aid}.pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.mimetype, "application/pdf")
        self.assertTrue(pdf_resp.data.startswith(b"%PDF-"))

    @patch("monitoring.boto3.client")
    def test_system_health_monitoring_and_cloudwatch(self, mock_cw_boto):
        mock_cw = MagicMock()
        mock_cw_boto.return_value = mock_cw

        resp = self.client.get("/")
        self.assertIn("X-Response-Time-Ms", resp.headers)

        health_resp = self.client.get("/health")
        metrics = health_resp.get_json()["metrics"]
        self.assertGreaterEqual(metrics["total_requests"], 1)
        self.assertGreaterEqual(metrics["avg_response_ms"], 0.0)

        from monitoring import SystemHealthMonitor
        cw_mon = SystemHealthMonitor(namespace="ScamSathiAI", enabled=True, region="ap-south-1")
        cw_mon.record_request("/analyze", 12.5)
        cw_mon.record_bedrock_call(failed=True)
        cw_mon.record_error()
        self.assertEqual(cw_mon.bedrock_failures, 1)
        self.assertEqual(cw_mon.app_errors, 1)
        self.assertGreaterEqual(mock_cw.put_metric_data.call_count, 3)

    def test_real_pdf_and_full_e2e_flow(self):
        import re
        from fpdf import FPDF

        app_module.app.config["CSRF_ENABLED"] = True

        def get_csrf(path="/"):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200)
            m = re.search(rb'name="csrf_token" value="([^"]+)"', res.data)
            self.assertIsNotNone(m)
            return m.group(1).decode("utf-8")

        # 1. Generate a real PDF and scan it via /scan-document with CSRF
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Helvetica", size=12)
        pdf.multi_cell(pdf.epw, 6, "Internship Offer Letter. Pay 999 registration fee via UPI hr@ybl. Contact hr.team@gmail.com http://bit.ly/offer-99")
        pdf_bytes = bytes(pdf.output())

        tok = get_csrf("/")
        scan = self.client.post(
            "/scan-document",
            data={"csrf_token": tok, "document": (io.BytesIO(pdf_bytes), "real_offer.pdf"), "doc_type": "Job Offer Letter", "language": "English"},
            content_type="multipart/form-data",
        )
        self.assertEqual(scan.status_code, 200)
        self.assertIn(b"real_offer.pdf", scan.data)
        self.assertIn(b"hr@ybl", scan.data)

        # 2. Check URL, Voice, Evidence PDF & JSON with CSRF
        tok = get_csrf("/")
        self.assertEqual(self.client.post("/check-url", data={"csrf_token": tok, "url": "http://sbi-kyc-update.xyz/login", "language": "Telugu"}).status_code, 200)
        tok = get_csrf("/")
        self.assertEqual(self.client.post("/voice-scan", data={"csrf_token": tok, "transcript": "CBI officer digital arrest narcotics parcel deposit immediately.", "language": "Hindi"}).status_code, 200)

        aid = app_module.LOCAL_HISTORY[0]["analysis_id"]
        self.assertEqual(self.client.get(f"/report/{aid}.pdf").status_code, 200)
        self.assertEqual(self.client.get(f"/report/{aid}.json").status_code, 200)

        # 3. Register -> Add Trusted Contact -> Alert -> Logout
        tok = get_csrf("/register")
        self.assertEqual(self.client.post("/register", data={"csrf_token": tok, "name": "Priya", "email": "priya@example.com", "password": "Password123"}, follow_redirects=True).status_code, 200)
        tok = get_csrf("/account")
        self.assertEqual(self.client.post("/account", data={"csrf_token": tok, "action": "add_contact", "contact_name": "Dad", "relation": "Parent", "contact_channel": "dad@example.com"}, follow_redirects=True).status_code, 200)
        cid = app_module.LOCAL_USERS["priya@example.com"]["family_contacts"][0]["id"]
        tok = get_csrf("/account")
        alert = self.client.post(f"/alert-family/{aid}", data={"csrf_token": tok, "contact_id": cid})
        self.assertEqual(alert.status_code, 200)
        self.assertIn(b"Dad", alert.data)
        self.assertEqual(self.client.get("/logout", follow_redirects=True).status_code, 200)


if __name__ == "__main__":
    unittest.main()
