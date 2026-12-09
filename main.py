import os
import re
import json
import uuid
import base64
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Dict, Any

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from dotenv import load_dotenv
from google import genai
from supabase import create_client, Client

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DB_PATH = BASE_DIR / "firewall_incidents.db"

# Load both standard .env and repository's api.env (without overriding real env vars)
load_dotenv(BASE_DIR / ".env")
load_dotenv(BASE_DIR / "api.env")


def is_configured(value: Optional[str]) -> bool:
    if not value:
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if lowered.startswith("your_") or lowered in {"placeholder", "changeme", "none", "null"}:
        return False
    return True


app = FastAPI(title="Project FIREWALL API", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Initialize Gemini Client
RAW_GEMINI_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_API_KEY = RAW_GEMINI_KEY.strip() if is_configured(RAW_GEMINI_KEY) else None
ai_client = genai.Client(api_key=GEMINI_API_KEY) if GEMINI_API_KEY else None

# Initialize Supabase Client (optional if running without DB; falls back to SQLite)
RAW_SUPABASE_URL = os.getenv("SUPABASE_URL")
RAW_SUPABASE_KEY = os.getenv("SUPABASE_KEY")
SUPABASE_URL = RAW_SUPABASE_URL.strip() if is_configured(RAW_SUPABASE_URL) else None
SUPABASE_KEY = RAW_SUPABASE_KEY.strip() if is_configured(RAW_SUPABASE_KEY) else None
supabase: Optional[Client] = (
    create_client(SUPABASE_URL, SUPABASE_KEY)
    if SUPABASE_URL and SUPABASE_KEY and SUPABASE_URL.startswith("http")
    else None
)

RAW_VT_KEY = os.getenv("VIRUSTOTAL_API_KEY")
VIRUSTOTAL_API_KEY = RAW_VT_KEY.strip() if is_configured(RAW_VT_KEY) else None


# --- Local SQLite Persistence (Fallback when Supabase is not configured) ---

def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_local_db() -> None:
    with closing(get_db_connection()) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    category TEXT NOT NULL,
                    target TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Open',
                    summary TEXT NOT NULL,
                    recommendation TEXT DEFAULT ''
                )
                """
            )


init_local_db()


# --- Request / Response Models ---

class PhishingRequest(BaseModel):
    text: str


class UrlRequest(BaseModel):
    url: str


class LogRequest(BaseModel):
    logs: str


class AssistantRequest(BaseModel):
    message: str
    recent_incidents: Optional[List[Dict[str, Any]]] = []


class IncidentCreate(BaseModel):
    category: str
    target: str
    severity: str
    status: str = "Open"
    summary: str
    recommendation: Optional[str] = ""


class IncidentStatusUpdate(BaseModel):
    status: str


# --- Helper Functions ---

def parse_gemini_json(raw_text: str) -> Dict[str, Any]:
    cleaned = re.sub(r"```json|```", "", raw_text).strip()
    return json.loads(cleaned)


def save_incident_to_db(incident: Dict[str, Any]) -> Dict[str, Any]:
    record = {
        "id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "category": incident["category"],
        "target": incident["target"][:120],
        "severity": incident["severity"],
        "status": incident.get("status", "Open"),
        "summary": incident["summary"],
        "recommendation": incident.get("recommendation", ""),
    }

    if supabase:
        try:
            res = supabase.table("incidents").insert({
                "category": record["category"],
                "target": record["target"][:65],
                "severity": record["severity"],
                "status": record["status"],
                "summary": record["summary"],
                "recommendation": record["recommendation"],
            }).execute()
            if res.data:
                return res.data[0]
            return record
        except Exception as e:
            print(f"Supabase insert warning (falling back to local SQLite): {e}")

    with closing(get_db_connection()) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO incidents (id, created_at, category, target, severity, status, summary, recommendation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["created_at"],
                    record["category"],
                    record["target"],
                    record["severity"],
                    record["status"],
                    record["summary"],
                    record["recommendation"],
                ),
            )
    return record


def list_incidents_from_db() -> List[Dict[str, Any]]:
    if supabase:
        try:
            res = supabase.table("incidents").select("*").order("created_at", desc=True).execute()
            return res.data or []
        except Exception as e:
            print(f"Supabase read warning (falling back to local SQLite): {e}")

    with closing(get_db_connection()) as conn:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC"
        ).fetchall()
        return [dict(row) for row in rows]


def update_incident_in_db(incident_id: str, status: str) -> Optional[Dict[str, Any]]:
    if supabase:
        try:
            res = supabase.table("incidents").update({"status": status}).eq("id", incident_id).execute()
            if res.data:
                return res.data[0]
            return None
        except Exception as e:
            print(f"Supabase update warning (falling back to local SQLite): {e}")

    with closing(get_db_connection()) as conn:
        with conn:
            cur = conn.execute(
                "UPDATE incidents SET status = ? WHERE id = ?",
                (status, incident_id),
            )
            if cur.rowcount == 0:
                return None
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return dict(row) if row else None


def delete_incident_from_db(incident_id: str) -> bool:
    if supabase:
        try:
            res = supabase.table("incidents").delete().eq("id", incident_id).execute()
            return bool(res.data)
        except Exception as e:
            print(f"Supabase delete warning (falling back to local SQLite): {e}")

    with closing(get_db_connection()) as conn:
        with conn:
            cur = conn.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))
            return cur.rowcount > 0


# --- Local Heuristic Fallbacks (Used when Gemini API is unconfigured or unavailable) ---

def fallback_phishing_analysis(text: str) -> Dict[str, Any]:
    lowered = text.lower()
    indicators: List[str] = []
    score = 0

    urgency_patterns = [
        r"\burgent\b", r"\bimmediately\b", r"\bsuspended\b", r"\blocked\b",
        r"\b24 hours\b", r"\b48 hours\b", r"\bfinal warning\b", r"\baction required\b",
        r"\bexpire\b", r"\bunauthorized\b", r"\bcompromised\b"
    ]
    credential_patterns = [
        r"\bverify your account\b", r"\bconfirm your identity\b", r"\bpassword\b",
        r"\botp\b", r"\bpin\b", r"\bssn\b", r"\bbank\b", r"\bkyc\b",
        r"\bcredit card\b", r"\bwire transfer\b", r"\blogin\b", r"\breset\b"
    ]
    lure_patterns = [
        r"\bprize\b", r"\bwinner\b", r"\blottery\b", r"\bgift card\b",
        r"\bcrypto\b", r"\binvoice attached\b", r"\brefund\b", r"\btax\b"
    ]

    if any(re.search(p, lowered) for p in urgency_patterns):
        indicators.append("Urgent or threatening language pressuring immediate action")
        score += 30
    if any(re.search(p, lowered) for p in credential_patterns):
        indicators.append("Requests sensitive credentials, identity verification, or financial info")
        score += 35
    if any(re.search(p, lowered) for p in lure_patterns):
        indicators.append("Contains financial lure, prize claim, or payment bait")
        score += 20
    if re.search(r"http://[^\s]+", lowered):
        indicators.append("Contains unencrypted HTTP link")
        score += 20
    if re.search(r"(bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly)", lowered):
        indicators.append("Uses obfuscated or shortened URL")
        score += 25
    if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", lowered) or "@" in text:
        if re.search(r"https?://[^\s]*@", lowered):
            indicators.append("Contains '@' credential-masking URL pattern")
            score += 30
        elif re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", lowered):
            indicators.append("Links directly to a raw IP address")
            score += 30
    if re.search(r"\bdear (customer|user|valued member|account holder)\b", lowered):
        indicators.append("Generic impersonal greeting typical of mass phishing")
        score += 15

    score = min(score, 98)
    is_phishing = score >= 45

    if score >= 75:
        severity = "Critical"
    elif score >= 50:
        severity = "High"
    elif score >= 25:
        severity = "Medium"
    else:
        severity = "Low"

    confidence = max(score, 82) if not is_phishing and score < 15 else max(score, 55)

    if not indicators:
        indicators.append("No high-risk phishing markers detected by heuristic scan")

    explanation = (
        f"Local heuristic analysis flagged {len(indicators)} risk indicator(s) suggesting social engineering or credential harvesting."
        if is_phishing
        else "Local heuristic analysis did not find strong phishing indicators in this message, though standard sender verification is still advised."
    )
    recommendation = (
        "Do not click any embedded links or reply with credentials. Verify the sender through an official website or phone number, and block/report the sender."
        if is_phishing
        else "Verify the sender's email domain independently before acting on any requests or downloading attachments."
    )

    return {
        "isPhishing": is_phishing,
        "severity": severity,
        "confidence": confidence,
        "indicators": indicators,
        "explanation": explanation,
        "recommendation": recommendation,
        "analysisMode": "local-heuristics",
    }


def extract_url_heuristics(url: str) -> List[str]:
    heuristics: List[str] = []
    if not url.lower().startswith("https://"):
        heuristics.append("Does not use HTTPS encryption")
    if "@" in url:
        heuristics.append("Contains '@' symbol (credential harvesting trick)")
    if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", url):
        heuristics.append("Uses raw IP address instead of domain name")
    if len(url) > 75:
        heuristics.append("Unusually long URL length")
    if re.search(r"(login|verify|bank|secure|update|account|kyc|signin|wallet)", url, re.IGNORECASE):
        heuristics.append("Contains sensitive action keywords")
    if "xn--" in url.lower():
        heuristics.append("Uses Punycode/IDN encoding (possible homograph attack)")
    if re.search(r"\.(tk|ml|ga|cf|gq|xyz|top|zip|click)(/|$|\?)", url, re.IGNORECASE):
        heuristics.append("Uses high-risk or frequently abused TLD")
    if re.search(r"(bit\.ly|tinyurl\.com|t\.co|rb\.gy)", url, re.IGNORECASE):
        heuristics.append("Uses URL shortener masking final destination")
    return heuristics


def fallback_url_analysis(
    url: str,
    heuristics: List[str],
    vt_stats: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    score = 10
    for h in heuristics:
        if "raw IP" in h or "'@'" in h or "Punycode" in h:
            score += 30
        elif "HTTPS" in h or "sensitive action" in h or "TLD" in h:
            score += 20
        else:
            score += 15

    if vt_stats:
        malicious = int(vt_stats.get("malicious", 0) or 0)
        suspicious = int(vt_stats.get("suspicious", 0) or 0)
        score += min(malicious * 20 + suspicious * 10, 60)

    score = min(score, 99)

    if score >= 80:
        risk_level = "Critical"
    elif score >= 55:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if heuristics or (vt_stats and (vt_stats.get("malicious", 0) or vt_stats.get("suspicious", 0))):
        explanation = (
            f"URL scored {score}/100 ({risk_level} risk) based on {len(heuristics)} structural heuristic(s)"
            + (" and VirusTotal telemetry." if vt_stats else ".")
        )
        recommendation = (
            "Avoid visiting this URL or entering any credentials. Inspect the domain in an isolated sandbox or block it at your DNS/proxy filter."
        )
    else:
        explanation = "No structural red flags were detected in this URL."
        recommendation = "Confirm the domain matches the expected legitimate organization before signing in."

    return {
        "riskLevel": risk_level,
        "riskScore": score,
        "heuristics": heuristics,
        "vtStats": vt_stats,
        "explanation": explanation,
        "recommendation": recommendation,
        "analysisMode": "local-heuristics",
    }


def fallback_assistant_reply(message: str, recent_incidents: List[Dict[str, Any]]) -> str:
    q = message.lower()
    incident_count = len(recent_incidents)
    critical_or_high = [
        i for i in recent_incidents
        if str(i.get("severity", "")).lower() in {"critical", "high"}
    ]

    summary_line = ""
    if incident_count > 0:
        latest = recent_incidents[0]
        summary_line = (
            f"\n\n**Current Incident Context:** You have **{incident_count}** recent incident(s) "
            f"({len(critical_or_high)} Critical/High). Most recent: "
            f"`{latest.get('category', 'Unknown')}` ({latest.get('severity', 'N/A')}) targeting "
            f"`{latest.get('target', 'N/A')}`."
        )

    if any(k in q for k in ["phish", "email", "sms", "scam", "link"]):
        return (
            "**Phishing Containment Playbook:**\n"
            "1. **Isolate & Do Not Interact:** Avoid clicking links, opening attachments, or replying.\n"
            "2. **Verify Out-of-Band:** Contact the supposed organization via a known official website or phone number.\n"
            "3. **Reset & Revoke:** If credentials were entered, immediately rotate the password, revoke active sessions, and enable MFA.\n"
            "4. **Block Indicators:** Block the sender domain and any extracted URLs in your mail gateway."
            + summary_line
        )
    if any(k in q for k in ["brute", "ssh", "password", "login", "ip", "log"]):
        return (
            "**Brute Force & Log Anomaly Response:**\n"
            "1. **Block Source IPs:** Add offending IPs to your firewall deny list or enable `fail2ban`.\n"
            "2. **Harden Authentication:** Disable password-based SSH logins in favor of key pairs and enforce MFA.\n"
            "3. **Audit Successful Logins:** Check logs around the attack window to confirm no unauthorized session succeeded.\n"
            "4. **Rate-Limit Endpoints:** Apply strict rate limiting and account lockouts on authentication routes."
            + summary_line
        )
    if any(k in q for k in ["sql", "sqli", "injection", "waf", "database"]):
        return (
            "**SQL Injection Mitigation Steps:**\n"
            "1. **Parameterized Queries:** Replace all string-concatenated SQL with prepared statements/ORM bindings.\n"
            "2. **Enable WAF Rules:** Block signatures like `UNION SELECT`, `' OR '1'='1`, and `DROP TABLE` at the edge.\n"
            "3. **Least Privilege DB Accounts:** Ensure the app database user cannot drop tables or read system schemas.\n"
            "4. **Audit Data Integrity:** Inspect database logs for unexpected reads or schema changes."
            + summary_line
        )
    if any(k in q for k in ["summary", "status", "threat", "incident", "what should", "next"]):
        if not recent_incidents:
            return (
                "**Security Posture Summary:** No recent incidents are currently logged.\n\n"
                "Run a scan in **Phishing Detector**, **URL Inspector**, or **Log Monitor** to evaluate suspicious artifacts, "
                "or ask about phishing triage, brute force containment, or SQL injection defense."
            )
        lines = [
            f"**Active Threat Briefing ({incident_count} recent incident(s)):**",
        ]
        for inc in recent_incidents[:5]:
            lines.append(
                f"- **[{inc.get('severity', 'Unknown')}] {inc.get('category', 'Incident')}** — "
                f"`{inc.get('target', 'N/A')}` ({inc.get('status', 'Open')}): {inc.get('summary', '')}"
            )
        lines.append(
            "\n**Recommended Next Actions:** Prioritize resolving **Critical** and **High** items first, "
            "block malicious IPs/URLs at your perimeter, and mark mitigated items as `Resolved` in the Incident Console."
        )
        return "\n".join(lines)

    return (
        "**Project FIREWALL Assistant (Local Playbook Mode):**\n"
        "I can help triage phishing emails, suspicious URLs, brute force attacks, SQL injection alerts, and active incidents.\n\n"
        "- Paste suspicious messages into **Phishing Detector** for social-engineering scoring.\n"
        "- Inspect questionable links in **URL Inspector** for structural heuristics and threat checks.\n"
        "- Scan server logs in **Log Monitor** to surface brute force, SQLi, and exfiltration patterns."
        + summary_line
    )


# --- Routes ---

@app.get("/")
def serve_frontend():
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return {"status": "Project FIREWALL Python backend online"}


@app.get("/api/health")
def health_check():
    return {
        "status": "Project FIREWALL Python backend online",
        "integrations": {
            "gemini": bool(ai_client),
            "virustotal": bool(VIRUSTOTAL_API_KEY),
            "supabase": bool(supabase),
        },
        "storageMode": "supabase" if supabase else "sqlite",
        "aiMode": "gemini-2.5-flash" if ai_client else "local-heuristics",
    }


# 1. AI-Based Phishing Detection
@app.post("/api/analyze-phishing")
def analyze_phishing(req: PhishingRequest):
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Message text is required")

    result: Optional[Dict[str, Any]] = None

    if ai_client:
        prompt = f"""
        You are an expert cybersecurity analyst for Project FIREWALL. Analyze the following email or message for phishing indicators.
        Return ONLY a valid JSON object with this exact structure (no markdown, no backticks):
        {{
          "isPhishing": true,
          "severity": "Critical",
          "confidence": 92,
          "indicators": ["Urgent threat language", "Suspicious link"],
          "explanation": "Brief explanation of why this is or isn't phishing.",
          "recommendation": "Practical defensive steps for the user."
        }}
        Valid severity values: "Critical", "High", "Medium", "Low".

        Message to analyze:
        \"\"\"{req.text}\"\"\"
        """
        try:
            response = ai_client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            result = parse_gemini_json(response.text)
            result["analysisMode"] = "gemini-ai"
        except Exception as e:
            print(f"Gemini phishing analysis failed, using local fallback: {e}")

    if result is None:
        result = fallback_phishing_analysis(req.text)

    incident_recorded = False
    if result.get("isPhishing") or result.get("severity") in ("High", "Critical"):
        save_incident_to_db({
            "category": "Phishing",
            "target": req.text.strip(),
            "severity": result.get("severity", "High"),
            "summary": result.get("explanation", "Suspicious phishing message detected"),
            "recommendation": result.get("recommendation", ""),
        })
        incident_recorded = True

    result["incidentRecorded"] = incident_recorded
    return result


# 2. Suspicious URL Analyzer (Heuristics + VirusTotal + Gemini / Local Fallback)
@app.post("/api/analyze-url")
async def analyze_url(req: UrlRequest):
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL is required")

    heuristics = extract_url_heuristics(url)

    vt_stats = None
    if VIRUSTOTAL_API_KEY:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                vt_res = await client.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": VIRUSTOTAL_API_KEY},
                )
                if vt_res.status_code == 200:
                    vt_json = vt_res.json()
                    vt_stats = vt_json.get("data", {}).get("attributes", {}).get("last_analysis_stats")
        except Exception as e:
            print(f"VirusTotal lookup skipped: {e}")

    result: Optional[Dict[str, Any]] = None

    if ai_client:
        prompt = f"""
        Analyze this URL for cybersecurity risks: "{url}"
        Detected structural heuristics: {json.dumps(heuristics)}
        VirusTotal scan stats (if available): {json.dumps(vt_stats)}

        Return ONLY a valid JSON object (no markdown, no backticks):
        {{
          "riskLevel": "Critical",
          "riskScore": 85,
          "heuristics": {json.dumps(heuristics)},
          "vtStats": {json.dumps(vt_stats)},
          "explanation": "Clear explanation of the URL risk.",
          "recommendation": "Actionable safety advice."
        }}
        Valid riskLevel values: "Critical", "High", "Medium", "Low".
        """
        try:
            response = ai_client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            result = parse_gemini_json(response.text)
            result["analysisMode"] = "gemini-ai"
        except Exception as e:
            print(f"Gemini URL analysis failed, using local fallback: {e}")

    if result is None:
        result = fallback_url_analysis(url, heuristics, vt_stats)

    incident_recorded = False
    if result.get("riskLevel") in ("Critical", "High", "Medium"):
        save_incident_to_db({
            "category": "Malicious URL",
            "target": url,
            "severity": result.get("riskLevel", "Medium"),
            "summary": result.get("explanation", "Suspicious URL flagged"),
            "recommendation": result.get("recommendation", ""),
        })
        incident_recorded = True

    result["incidentRecorded"] = incident_recorded
    return result


# 3. Rule-Based Security Log Monitoring
@app.post("/api/analyze-logs")
def analyze_logs(req: LogRequest):
    if not req.logs.strip():
        raise HTTPException(status_code=400, detail="Log content is required")

    lines = req.logs.splitlines()
    alerts: List[Dict[str, Any]] = []
    failed_login_counts: Dict[str, int] = {}
    brute_force_reported: set = set()

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue

        # Rule 1: Repeated failed login attempts
        fail_match = re.search(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)", line, re.IGNORECASE)
        if fail_match:
            ip = fail_match.group(1)
            failed_login_counts[ip] = failed_login_counts.get(ip, 0) + 1
            if failed_login_counts[ip] == 3 and ip not in brute_force_reported:
                brute_force_reported.add(ip)
                alert = {
                    "lineNum": idx,
                    "type": "Brute Force Attempt",
                    "severity": "Critical",
                    "detail": f"Multiple failed login attempts detected from IP {ip}",
                    "raw": line,
                }
                alerts.append(alert)
                save_incident_to_db({
                    "category": "Log Anomaly",
                    "target": f"{ip} (Brute Force)",
                    "severity": "Critical",
                    "summary": alert["detail"],
                    "recommendation": "Block source IP at firewall and enforce MFA/SSH keys.",
                })

        # Rule 2: SQL Injection patterns
        if re.search(r"(' OR '1'='1|UNION SELECT|DROP TABLE)", line, re.IGNORECASE):
            alert = {
                "lineNum": idx,
                "type": "SQL Injection Attack",
                "severity": "Critical",
                "detail": "Malicious SQL payload detected in request logs.",
                "raw": line,
            }
            alerts.append(alert)
            save_incident_to_db({
                "category": "Log Anomaly",
                "target": line,
                "severity": "Critical",
                "summary": alert["detail"],
                "recommendation": "Use parameterized queries and inspect WAF rules.",
            })

        # Rule 3: Unusual data export / privilege escalation
        if re.search(r"(large data export|unauthorized access|root privilege)", line, re.IGNORECASE):
            alert = {
                "lineNum": idx,
                "type": "Data Exfiltration / Privilege Anomaly",
                "severity": "High",
                "detail": "Suspicious bulk data transfer or privilege event.",
                "raw": line,
            }
            alerts.append(alert)
            save_incident_to_db({
                "category": "Log Anomaly",
                "target": line,
                "severity": "High",
                "summary": alert["detail"],
                "recommendation": "Revoke suspicious sessions and audit access logs.",
            })

        # Rule 4: Path Traversal / Command Injection probes
        if re.search(r"(\.\./\.\./|/etc/passwd|; ?wget |; ?curl |<script>)", line, re.IGNORECASE):
            alert = {
                "lineNum": idx,
                "type": "Web Exploit / Traversal Probe",
                "severity": "High",
                "detail": "Directory traversal, XSS, or remote command execution probe detected.",
                "raw": line,
            }
            alerts.append(alert)
            save_incident_to_db({
                "category": "Log Anomaly",
                "target": line,
                "severity": "High",
                "summary": alert["detail"],
                "recommendation": "Sanitize request paths/inputs and block offending client IP.",
            })

    return {
        "alerts": alerts,
        "totalAlerts": len(alerts),
        "linesScanned": len(lines),
    }


# 4. AI-Powered Security Assistant
@app.post("/api/assistant")
def security_assistant(req: AssistantRequest):
    if not req.message.strip():
        raise HTTPException(status_code=400, detail="Message is required")

    recent = req.recent_incidents
    if not recent:
        recent = list_incidents_from_db()[:10]

    if ai_client:
        prompt = f"""
        You are the Project FIREWALL AI Security Assistant.
        Explain detected threats in simple, clear language, provide practical defensive steps,
        and guide users on what to do next during a cyber incident.

        Recent Active Incidents:
        {json.dumps(recent or [])}

        User Question: "{req.message}"
        """
        try:
            response = ai_client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            return {"reply": response.text, "analysisMode": "gemini-ai"}
        except Exception as e:
            print(f"Gemini assistant failed, using local playbook fallback: {e}")

    return {
        "reply": fallback_assistant_reply(req.message, recent or []),
        "analysisMode": "local-heuristics",
    }


# 5. Incident Management Endpoints (Supabase or Local SQLite)
@app.get("/api/incidents")
def get_incidents():
    incidents = list_incidents_from_db()
    return {
        "incidents": incidents,
        "storage": "supabase" if supabase else "sqlite",
    }


@app.post("/api/incidents")
def create_incident(incident: IncidentCreate):
    created = save_incident_to_db(incident.model_dump())
    return {"message": "Incident recorded", "incident": created}


@app.patch("/api/incidents/{incident_id}")
def update_incident_status(incident_id: str, body: IncidentStatusUpdate):
    updated = update_incident_in_db(incident_id, body.status)
    if updated is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"updated": updated}


@app.delete("/api/incidents/{incident_id}")
def delete_incident(incident_id: str):
    deleted = delete_incident_from_db(incident_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"deleted": incident_id}


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
