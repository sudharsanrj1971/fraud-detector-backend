import re
import os
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# ─── App Setup ───────────────────────────────────────────────
app = FastAPI(
    title="Fraud Detector API",
    description="AI-powered scholarship & job fraud detection",
    version="1.0.0",
)

# CORS — allow frontend origins
origins = [
    "http://localhost:5173",
    "http://localhost:3000",
    os.getenv("FRONTEND_URL", ""),
]
# Filter out empty strings
origins = [o for o in origins if o]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins if origins else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Models ──────────────────────────────────────────────────
class VerifyRequest(BaseModel):
    content: Optional[str] = ""
    url: Optional[str] = ""


class VerifyResponse(BaseModel):
    risk_score: float
    verdict: str
    flagged_keywords: list[str]
    input_type: str
    timestamp: str


# ─── NLP Scam Patterns ──────────────────────────────────────
SCAM_PATTERNS = [
    (re.compile(r"urgent(ly)?[\s\-]*(pay|send|transfer|deposit)", re.I), "⚠️ Urgent Payment Request", 0.18),
    (re.compile(r"no\s*interview\s*(required|needed|necessary)", re.I), "⚠️ No Interview Required", 0.15),
    (re.compile(r"registration\s*fee", re.I), "💰 Registration Fee Demanded", 0.20),
    (re.compile(r"processing\s*fee", re.I), "💰 Processing Fee Required", 0.18),
    (re.compile(r"whatsapp[\s\-]*only", re.I), "📱 WhatsApp-Only Communication", 0.15),
    (re.compile(r"guarantee[d]?\s*(admission|job|placement|position)", re.I), "🎯 Guaranteed Admission/Job", 0.16),
    (re.compile(r"pay\s*(now|immediately|today|asap)", re.I), "⏰ Immediate Payment Pressure", 0.18),
    (re.compile(r"limited\s*(seats?|spots?|time|openings?|positions?)", re.I), "⏳ False Scarcity Tactics", 0.12),
    (re.compile(r"100%\s*(free|scholarship|placement|guaranteed)", re.I), "🎁 Too Good To Be True Offer", 0.15),
    (re.compile(r"western\s*union|money\s*gram|bitcoin|crypto(currency)?", re.I), "💳 Suspicious Payment Method", 0.20),
    (re.compile(r"click\s*(here|below|now)\s*(to\s*apply)?", re.I), "🔗 Suspicious Call-to-Action", 0.10),
    (re.compile(r"congratulations\s*!?\s*you\s*(have\s*been|are)\s*(selected|chosen|shortlisted)", re.I), "🎉 Unsolicited Selection Claim", 0.18),
    (re.compile(r"send\s*(your\s*)?(documents?|id|passport|aadhaar)", re.I), "📄 Personal Document Request", 0.15),
    (re.compile(r"(act|apply|respond)\s*(fast|quick|now|immediately|within\s*\d+\s*(hour|day))", re.I), "⏰ Urgency Pressure", 0.14),
    (re.compile(r"work\s*from\s*home.*\$?\d+.*per\s*(hour|day|week)", re.I), "🏠 Suspicious Work-From-Home Offer", 0.14),
    (re.compile(r"no\s*(experience|qualification|skill)s?\s*(required|needed|necessary)", re.I), "📋 No Qualifications Required", 0.12),
    (re.compile(r"(earn|make|income)\s*\$?\d{3,}.*per\s*(day|week|hour)", re.I), "💸 Unrealistic Income Claims", 0.16),
    (re.compile(r"advance\s*(fee|payment|deposit)", re.I), "💰 Advance Fee Request", 0.20),
]

# ─── URL Analysis ────────────────────────────────────────────
SUSPICIOUS_TLDS = {".xyz", ".top", ".work", ".click", ".buzz", ".gq", ".ml", ".tk", ".cf", ".ga", ".icu", ".cam", ".rest", ".monster"}
SHORTENED_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "shorturl.at", "cutt.ly"}


def analyze_url(url: str) -> tuple[float, list[str]]:
    """Analyze a URL for suspicious indicators."""
    if not url or not url.strip():
        return 0.0, []

    score = 0.0
    flags = []

    url_lower = url.lower().strip()

    # Parse URL
    try:
        parsed = urlparse(url_lower if "://" in url_lower else f"http://{url_lower}")
        domain = parsed.netloc or parsed.path.split("/")[0]
    except Exception:
        flags.append("🌐 Malformed URL")
        return 0.3, flags

    # Check TLDs
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            flags.append(f"🌐 Suspicious Domain Extension ({tld})")
            score += 0.22
            break

    # Check shortened links
    for short_domain in SHORTENED_DOMAINS:
        if short_domain in domain:
            flags.append(f"🔗 Shortened URL Detected ({short_domain})")
            score += 0.18
            break

    # IP-based URL
    if re.match(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain):
        flags.append("🖥️ IP-Based URL (No Domain Name)")
        score += 0.25

    # HTTP (not HTTPS)
    if url_lower.startswith("http://"):
        flags.append("🔓 Insecure HTTP Connection")
        score += 0.10

    # Excessive subdomains
    parts = domain.split(".")
    if len(parts) > 4:
        flags.append("🌐 Excessive Subdomains (Possible Spoofing)")
        score += 0.15

    # Suspicious keywords in URL
    url_scam_words = ["free", "winner", "prize", "claim", "verify-account", "login-secure", "update-payment"]
    for word in url_scam_words:
        if word in url_lower:
            flags.append(f"🔍 Suspicious Keyword in URL: '{word}'")
            score += 0.12
            break

    return score, flags


def analyze_text(content: str) -> tuple[float, list[str]]:
    """Analyze text content for scam patterns."""
    if not content or not content.strip():
        return 0.0, []

    score = 0.0
    flags = []

    for pattern, label, weight in SCAM_PATTERNS:
        if pattern.search(content):
            flags.append(label)
            score += weight

    # Check for ALL CAPS sections (a scam red flag)
    words = content.split()
    caps_words = sum(1 for w in words if w.isupper() and len(w) > 2)
    if caps_words > 5:
        flags.append("🔠 Excessive CAPS Used (Attention Manipulation)")
        score += 0.08

    # Check for excessive exclamation marks
    if content.count("!") > 5:
        flags.append("❗ Excessive Exclamation Marks")
        score += 0.06

    return score, flags


# ─── Main Endpoint ───────────────────────────────────────────
@app.post("/api/verify", response_model=VerifyResponse)
async def verify(request: VerifyRequest):
    """Analyze text and/or URL for fraud indicators."""
    total_score = 0.0
    all_flags = []

    # Determine input type
    input_type = "Text"
    if request.url and request.url.strip():
        input_type = "URL" if not request.content or not request.content.strip() else "Both"

    # Analyze text
    text_score, text_flags = analyze_text(request.content or "")
    total_score += text_score
    all_flags.extend(text_flags)

    # Analyze URL
    url_score, url_flags = analyze_url(request.url or "")
    total_score += url_score
    all_flags.extend(url_flags)

    # Clamp score
    risk_score = round(min(total_score, 1.0), 2)

    # Determine verdict
    if risk_score > 0.7:
        verdict = "Fraudulent"
    elif risk_score > 0.3:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    # ── Supabase Logging (optional) ────────────────────────
    supabase_url = os.getenv("SUPABASE_URL")
    supabase_key = os.getenv("SUPABASE_KEY")

    if supabase_url and supabase_key:
        try:
            from supabase import create_client
            supabase = create_client(supabase_url, supabase_key)
            supabase.table("detection_logs").insert({
                "input_type": input_type,
                "raw_content": (request.content or request.url or "")[:2000],
                "risk_score": risk_score,
                "verdict": verdict,
                "flagged_keywords": all_flags,
            }).execute()
        except Exception as e:
            print(f"Supabase logging failed: {e}")

    return VerifyResponse(
        risk_score=risk_score,
        verdict=verdict,
        flagged_keywords=all_flags,
        input_type=input_type,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


# ─── Health Check ────────────────────────────────────────────
@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "Fraud Detector API"}
