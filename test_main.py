import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

import main


class FirewallAppTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.test_db = Path(self.tmp_dir.name) / "test_incidents.db"
        self.patches = [
            patch.object(main, "DB_PATH", self.test_db),
            patch.object(main, "supabase", None),
            patch.object(main, "ai_client", None),
        ]
        for p in self.patches:
            p.start()
        main.init_local_db()
        self.client = TestClient(main.app)

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp_dir.cleanup()

    def test_serves_frontend_and_health(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Project FIREWALL", res.text)

        css_res = self.client.get("/static/styles.css")
        self.assertEqual(css_res.status_code, 200)

        js_res = self.client.get("/static/app.js")
        self.assertEqual(js_res.status_code, 200)

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        body = health.json()
        self.assertEqual(body["status"], "Project FIREWALL Python backend online")
        self.assertEqual(body["storageMode"], "sqlite")

    def test_phishing_detection_and_incident_logging(self):
        res = self.client.post(
            "/api/analyze-phishing",
            json={
                "text": "URGENT: Your bank account is suspended. Verify your password and OTP at http://198.51.100.10/login immediately."
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["isPhishing"])
        self.assertIn(data["severity"], {"High", "Critical"})
        self.assertTrue(data["incidentRecorded"])

        incidents = self.client.get("/api/incidents").json()["incidents"]
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["category"], "Phishing")

    def test_url_analysis_heuristics(self):
        res = self.client.post(
            "/api/analyze-url",
            json={
                "url": "http://login@198.51.100.42/verify/account?token=123456789012345678901234567890"
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertGreaterEqual(data["riskScore"], 55)
        self.assertIn(data["riskLevel"], {"High", "Critical"})
        self.assertGreaterEqual(len(data["heuristics"]), 3)

    def test_log_monitoring_rules(self):
        sample_logs = "\n".join(
            [
                "sshd: Failed password for root from 203.0.113.5 port 22 ssh2",
                "sshd: Failed password for root from 203.0.113.5 port 22 ssh2",
                "sshd: Failed password for root from 203.0.113.5 port 22 ssh2",
                "nginx: GET /login?u=admin' OR '1'='1 HTTP/1.1",
                "audit: Large data export by unknown user",
                "nginx: GET /../../etc/passwd HTTP/1.1",
            ]
        )
        res = self.client.post("/api/analyze-logs", json={"logs": sample_logs})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["totalAlerts"], 4)
        types = {a["type"] for a in data["alerts"]}
        self.assertIn("Brute Force Attempt", types)
        self.assertIn("SQL Injection Attack", types)
        self.assertIn("Data Exfiltration / Privilege Anomaly", types)
        self.assertIn("Web Exploit / Traversal Probe", types)

    def test_incident_crud_and_assistant(self):
        created = self.client.post(
            "/api/incidents",
            json={
                "category": "Unauthorized Access",
                "target": "192.0.2.15",
                "severity": "High",
                "summary": "Repeated unauthorized SSH login attempts",
                "recommendation": "Block IP at firewall",
            },
        )
        self.assertEqual(created.status_code, 200)
        inc_id = created.json()["incident"]["id"]

        patched = self.client.patch(f"/api/incidents/{inc_id}", json={"status": "Resolved"})
        self.assertEqual(patched.status_code, 200)
        self.assertEqual(patched.json()["updated"]["status"], "Resolved")

        assistant = self.client.post(
            "/api/assistant",
            json={"message": "Summarize our active incidents"},
        )
        self.assertEqual(assistant.status_code, 200)
        self.assertIn("192.0.2.15", assistant.json()["reply"])

        deleted = self.client.delete(f"/api/incidents/{inc_id}")
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(self.client.get("/api/incidents").json()["incidents"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
