import os
import re
import json
import base64
from typing import List, Optional, Dict, Any

import http
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv
from google import genai
from supabase import create_client, Client

load_dotenv()

app = FastAPI(title="Project FIREWALL API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Gemini Client
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
ai_client = genai.Client(api_key=GEMINI_API_KEY) if GEMINI_API_KEY else None

# Initialize Supabase Client (optional if running without DB)
SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
supabase: Optional[Client] = (
    create_client(SUPABASE_URL, SUPABASE_KEY)
    if SUPABASE_URL and SUPABASE_KEY and SUPABASE_URL.startswith("http")
    else None
)

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")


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

def save_incident_to_db(incident: Dict[str, Any]) -> None:
    if not supabase:
        return
    try:
        supabase.table("incidents").insert({
            "category": incident["category"],
            "target": incident["target"][:65],
            "severity": incident["severity"],
            "status": incident.get("status", "Open"),
            "summary": incident["summary"],
            "recommendation": incident.get("recommendation", "")
        }).execute()
    except Exception as e:
        print(f"Supabase insert warning: {e}")


# --- Routes ---

@app.get("/")
def health_check():
    return {"status": "Project FIREWALL Python backend online"}


# 1. AI-Based Phishing Detection
@app.post("/api/analyze-phishing")
def analyze_phishing(req: PhishingRequest):
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Message text is required")
    if not ai_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY is not configured")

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

        if result.get("isPhishing") or result.get("severity") in ("High", "Critical"):
            save_incident_to_db({
                "category": "Phishing",
                "target": req.text,
                "severity": result.get("severity", "High"),
                "summary": result.get("explanation", "Suspicious phishing message detected"),
                "recommendation": result.get("recommendation", "")
            })

        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Phishing analysis failed: {str(e)}")


# 2. Suspicious URL Analyzer (Heuristics + VirusTotal + Gemini)
@app.post("/api/analyze-url")
async def analyze_url(req: UrlRequest):
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL is required")
    if not ai_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY is not configured")

    heuristics: List[str] = []
    if not url.startswith("https://"):
        heuristics.append("Does not use HTTPS encryption")
    if "@" in url:
        heuristics.append("Contains '@' symbol (credential harvesting trick)")
    if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", url):
        heuristics.append("Uses raw IP address instead of domain name")
    if len(url) > 75:
        heuristics.append("Unusually long URL length")
    if re.search(r"(login|verify|bank|secure|update|account|kyc)", url, re.IGNORECASE):
        heuristics.append("Contains sensitive action keywords")

    vt_stats = None
    if VIRUSTOTAL_API_KEY and VIRUSTOTAL_API_KEY != "your_virustotal_api_key_here":
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                vt_res = await client.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": VIRUSTOTAL_API_KEY}
                )
                if vt_res.status_code == 200:
                    vt_json = vt_res.json()
                    vt_stats = vt_json.get("data", {}).get("attributes", {}).get("last_analysis_stats")
        except Exception as e:
            print(f"VirusTotal lookup skipped: {e}")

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

        if result.get("riskLevel") in ("Critical", "High", "Medium"):
            save_incident_to_db({
                "category": "Malicious URL",
                "target": url,
                "severity": result.get("riskLevel", "Medium"),
                "summary": result.get("explanation", "Suspicious URL flagged"),
                "recommendation": result.get("recommendation", "")
            })

        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"URL analysis failed: {str(e)}")


# 3. Rule-Based Security Log Monitoring
@app.post("/api/analyze-logs")
def analyze_logs(req: LogRequest):
    lines = req.logs.splitlines()
    alerts = []
    failed_login_counts: Dict[str, int] = {}

    for idx, line in enumerate(lines, start=1):
        # Rule 1: Repeated failed login attempts
        fail_match = re.search(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)", line, re.IGNORECASE)
        if fail_match:
            ip = fail_match.group(1)
            failed_login_counts[ip] = failed_login_counts.get(ip, 0) + 1
            if failed_login_counts[ip] == 3:
                alert = {
                    "lineNum": idx,
                    "type": "Brute Force Attempt",
                    "severity": "Critical",
                    "detail": f"Multiple failed login attempts detected from IP {ip}",
                    "raw": line
                }
                alerts.append(alert)
                save_incident_to_db({
                    "category": "Log Anomaly",
                    "target": f"{ip} (Brute Force)",
                    "severity": "Critical",
                    "summary": alert["detail"],
                    "recommendation": "Block source IP at firewall and enforce MFA/SSH keys."
                })

        # Rule 2: SQL Injection patterns
        if re.search(r"(' OR '1'='1|UNION SELECT|DROP TABLE)", line, re.IGNORECASE):
            alert = {
                "lineNum": idx,
                "type": "SQL Injection Attack",
                "severity": "Critical",
                "detail": "Malicious SQL payload detected in request logs.",
                "raw": line
            }
            alerts.append(alert)
            save_incident_to_db({
                "category": "Log Anomaly",
                "target": line,
                "severity": "Critical",
                "summary": alert["detail"],
                "recommendation": "Use parameterized queries and inspect WAF rules."
            })

        # Rule 3: Unusual data export / privilege escalation
        if re.search(r"(large data export|unauthorized access|root privilege)", line, re.IGNORECASE):
            alert = {
                "lineNum": idx,
                "type": "Data Exfiltration / Privilege Anomaly",
                "severity": "High",
                "detail": "Suspicious bulk data transfer or privilege event.",
                "raw": line
            }
            alerts.append(alert)
            save_incident_to_db({
                "category": "Log Anomaly",
                "target": line,
                "severity": "High",
                "summary": alert["detail"],
                "recommendation": "Revoke suspicious sessions and audit access logs."
            })

    return {"alerts": alerts, "totalAlerts": len(alerts)}


# 4. AI-Powered Security Assistant
@app.post("/api/assistant")
def security_assistant(req: AssistantRequest):
    if not req.message.strip():
        raise HTTPException(status_code=400, detail="Message is required")
    if not ai_client:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY is not configured")

    prompt = f"""
    You are the Project FIREWALL AI Security Assistant.
    Explain detected threats in simple, clear language, provide practical defensive steps,
    and guide users on what to do next during a cyber incident.

    Recent Active Incidents:
    {json.dumps(req.recent_incidents or [])}

    User Question: "{req.message}"
    """

    try:
        response = ai_client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
        )
        return {"reply": response.text}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Assistant error: {str(e)}")


# 5. Incident Management Endpoints (Supabase)
@app.get("/api/incidents")
def get_incidents():
    if not supabase:
        return {"incidents": []}
    res = supabase.table("incidents").select("*").order("created_at", desc=True).execute()
    return {"incidents": res.data or []}


@app.post("/api/incidents")
def create_incident(incident: IncidentCreate):
    save_incident_to_db(incident.model_dump())
    return {"message": "Incident recorded"}


@app.patch("/api/incidents/{incident_id}")
def update_incident_status(incident_id: str, body: IncidentStatusUpdate):
    if not supabase:
        return {"id": incident_id, "status": body.status}
    res = supabase.table("incidents").update({"status": body.status}).eq("id", incident_id).execute()
    return {"updated": res.data}