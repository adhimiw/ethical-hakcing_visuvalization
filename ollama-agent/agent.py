"""
AuthGuard Ollama Security Agent v2 — All Modules
─────────────────────────────────────────────────
Runs as FastAPI on :5050. Polls MongoDB attack logs every 30s,
sends them to llama3.2:3b for analysis + risk scoring.

Endpoints:
  GET  /status          — Ollama health + model status
  GET  /summary         — AI threat summary (last hour)
  POST /analyze         — Ask the AI any security question
  GET  /module-report/:mod — Deep analysis per module
  GET  /leaderboard     — Attack type stats ranked by risk
"""

import os, json, asyncio, logging
from datetime import datetime, timedelta
from typing import Optional

import httpx, uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pymongo import MongoClient
from apscheduler.schedulers.asyncio import AsyncIOScheduler

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("authguard-agent")

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://ollama:11434")
MONGO_URI   = os.getenv("MONGO_URI", "mongodb://admin:authguard_secret@mongo:27017/authguard?authSource=admin")
MODEL_NAME  = os.getenv("MODEL_NAME", "llama3.2:3b")

mongo = MongoClient(MONGO_URI)
db    = mongo["authguard"]
logs  = db["attacklogs"]

app = FastAPI(title="AuthGuard Security Agent", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ── Ollama helper ─────────────────────────────────────────
async def ask(prompt: str, system: str = "") -> str:
    async with httpx.AsyncClient(timeout=90.0) as client:
        payload = {"model": MODEL_NAME, "prompt": prompt, "stream": False}
        if system: payload["system"] = system
        try:
            r = await client.post(f"{OLLAMA_HOST}/api/generate", json=payload)
            r.raise_for_status()
            return r.json().get("response", "").strip()
        except Exception as e:
            return f"[LLM unavailable: {e}]"

# ── System prompt ─────────────────────────────────────────
SYSTEM = """You are AuthGuard, a local AI cybersecurity analyst for an ethical hacking lab.
Analyze attack logs and respond with JSON only:
{
  "explanation": "1-2 sentence technical description of the attack",
  "riskScore": <0-100 integer>,
  "technique": "OWASP/MITRE category (e.g. OWASP A03:2021 Injection)",
  "countermeasure": "1 sentence specific defense recommendation"
}"""

MODULE_CONTEXT = {
    "sql_injection":         "OWASP A03:2021 — Injection. Parameterized queries are the primary defense.",
    "xss_injection":         "OWASP A03:2021 — XSS. Output encoding + CSP headers are critical.",
    "jwt_alg_none_attack":   "JWT alg:none vulnerability. Server must explicitly whitelist algorithms.",
    "jwt_replay_attack":     "JWT replay. Implement refresh token rotation with Redis blacklist.",
    "jwt_token_confusion":   "JWT token type confusion. Verify 'type' claim on every request.",
    "malicious_file_upload": "OWASP A04 — Insecure Design. Magic bytes + extension whitelist + UUID rename.",
    "idor_access_control":   "OWASP A01:2021 — Broken Access Control. Object-level authorization on every request.",
    "csrf_attack":           "OWASP A01:2021 — CSRF. SameSite cookies + CSRF token pattern.",
    "reconnaissance":        "Information gathering phase. Minimize information disclosure.",
    "brute_force":           "Credential stuffing / brute force. Rate limiting + account lockout.",
    "otp_bypass_attempt":    "OTP brute force. Max 3 attempts per 10 minutes, single-use tokens.",
    "captcha_bypass_attempt":"CAPTCHA bypass. Single-use captcha tokens, magic bytes check.",
    "hold_bypass_attempt":   "Hold button bypass. Timing validation + server-side token verification.",
    "rapid_fire_login":      "Automated login spam. Redis rate limiter blocks excess requests.",
    "email_enumeration":     "User enumeration. Identical responses + timing normalization.",
}

async def analyze_log(doc: dict) -> dict:
    attack_type = doc.get("attackType", "unknown")
    context = MODULE_CONTEXT.get(attack_type, "")

    prompt = f"""Analyze this security attack log from an ethical hacking lab:

Attack Type: {attack_type}
OWASP Context: {context}
IP: {doc.get('ip', '?')}
Endpoint: {doc.get('endpoint', '/')}
Reason: {doc.get('reason', 'none')}
Blocked: {doc.get('blocked', False)}
Payload sample: {json.dumps(doc.get('payload', {}))[:300]}

Respond with JSON only."""

    raw = await ask(prompt, SYSTEM)
    try:
        start, end = raw.find("{"), raw.rfind("}") + 1
        result = json.loads(raw[start:end])
        return {
            "explanation":   result.get("explanation", raw[:200]),
            "riskScore":     min(100, max(0, int(result.get("riskScore", 50)))),
            "technique":     result.get("technique", "Unknown"),
            "countermeasure":result.get("countermeasure", "Review security controls."),
        }
    except:
        return {"explanation": raw[:200], "riskScore": 50, "technique": "Unknown", "countermeasure": "Review logs."}

# ── Scheduled analysis job ────────────────────────────────
async def analyze_pending():
    pending = list(logs.find({"llmAnalysis": None}).limit(5))
    if not pending: return

    log.info(f"🤖 Analyzing {len(pending)} logs with {MODEL_NAME}...")
    for doc in pending:
        result = await analyze_log(doc)
        logs.update_one(
            {"_id": doc["_id"]},
            {"$set": {
                "llmAnalysis":     result["explanation"],
                "riskScore":       result["riskScore"],
                "llmTechnique":    result["technique"],
                "llmCountermeasure": result["countermeasure"],
                "analyzedAt":      datetime.utcnow(),
            }},
        )
        log.info(f"  ✅ {doc.get('attackType')} → Risk: {result['riskScore']} | {result['technique']}")

# ── API Endpoints ─────────────────────────────────────────
class Query(BaseModel):
    question: str

@app.post("/analyze")
async def analyze_question(q: Query):
    system = """You are a cybersecurity expert for an ethical hacking lab.
Answer with practical, technical depth. Explain attack mechanics AND defenses.
Keep it beginner-friendly but accurate."""
    answer = await ask(q.question, system)
    return {"answer": answer, "model": MODEL_NAME}

@app.get("/summary")
async def threat_summary():
    since = datetime.utcnow() - timedelta(hours=1)
    recent = list(logs.find({"timestamp": {"$gte": since}}).limit(30))
    total  = logs.count_documents({})

    if not recent:
        return {"summary": "No attacks in the last hour. System quiet.", "total": total, "lastHour": 0}

    # Group by type
    by_type = {}
    for l in recent:
        t = l.get("attackType","unknown")
        by_type[t] = by_type.get(t, 0) + 1

    lines = "\n".join([f"- {t}: {n} attempts" for t, n in sorted(by_type.items(), key=lambda x: -x[1])])
    avg_risk = sum(l.get("riskScore",0) or 0 for l in recent) / len(recent)

    prompt = f"""Summarize this 1-hour attack report for a student learning ethical hacking.
Be educational — explain what each attack type means and how well the defenses held.
Keep it under 150 words.

Last hour attack summary:
{lines}
Average risk score: {avg_risk:.0f}/100
Total blocked: {sum(1 for l in recent if l.get('blocked'))} / {len(recent)}"""

    summary = await ask(prompt, "You are a cybersecurity teacher. Be concise and educational.")
    return {
        "summary": summary,
        "total": total,
        "lastHour": len(recent),
        "byType": by_type,
        "avgRisk": round(avg_risk, 1),
    }

@app.get("/module-report/{module}")
async def module_report(module: str):
    module_attack_types = {
        "auth":   ["brute_force","hold_bypass_attempt","captcha_bypass_attempt","otp_bypass_attempt","rapid_fire_login"],
        "sqli":   ["sql_injection"],
        "xss":    ["xss_injection"],
        "jwt":    ["jwt_alg_none_attack","jwt_replay_attack","jwt_token_confusion"],
        "upload": ["malicious_file_upload"],
        "idor":   ["idor_access_control"],
        "csrf":   ["csrf_attack"],
        "recon":  ["reconnaissance","email_enumeration"],
    }

    types = module_attack_types.get(module, [])
    module_logs = list(logs.find({"attackType": {"$in": types}}).sort("timestamp", -1).limit(20))

    if not module_logs:
        return {"module": module, "report": f"No attacks logged yet for module: {module}", "count": 0}

    avg_risk = sum(l.get("riskScore", 50) or 50 for l in module_logs) / len(module_logs)
    blocked_pct = sum(1 for l in module_logs if l.get("blocked")) / len(module_logs) * 100

    context = MODULE_CONTEXT.get(types[0] if types else "", "")

    prompt = f"""Generate a brief security report for Module: {module.upper()}
Attack count: {len(module_logs)}
Average risk score: {avg_risk:.0f}/100
Blocked percentage: {blocked_pct:.0f}%
OWASP Context: {context}

Write 3-4 sentences: what was attacked, how well defenses performed, key lesson learned."""

    report = await ask(prompt, "You are a cybersecurity instructor writing a lab report.")
    return {
        "module": module, "report": report,
        "count": len(module_logs),
        "avgRisk": round(avg_risk, 1),
        "blockedPercent": round(blocked_pct, 1),
    }

@app.get("/leaderboard")
async def leaderboard():
    pipeline = [
        {"$group": {
            "_id": "$attackType",
            "count": {"$sum": 1},
            "blocked": {"$sum": {"$cond": ["$blocked", 1, 0]}},
            "avgRisk": {"$avg": "$riskScore"},
        }},
        {"$sort": {"count": -1}},
    ]
    results = list(logs.aggregate(pipeline))
    return {"leaderboard": results, "totalAttacks": sum(r["count"] for r in results)}

@app.get("/status")
async def status():
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get(f"{OLLAMA_HOST}/api/tags")
            models = [m["name"] for m in r.json().get("models", [])]
            return {
                "ollama": "ok",
                "model": MODEL_NAME,
                "modelLoaded": any(MODEL_NAME in m for m in models),
                "availableModels": models,
                "totalLogsAnalyzed": logs.count_documents({"llmAnalysis": {"$ne": None}}),
                "pendingAnalysis": logs.count_documents({"llmAnalysis": None}),
            }
    except Exception as e:
        return {"ollama": "error", "error": str(e)}

@app.on_event("startup")
async def startup():
    log.info(f"🚀 AuthGuard Agent v2 starting. Model: {MODEL_NAME}")

    async with httpx.AsyncClient(timeout=300) as client:
        try:
            log.info(f"📦 Pulling {MODEL_NAME}...")
            async with client.stream("POST", f"{OLLAMA_HOST}/api/pull", json={"name": MODEL_NAME}) as r:
                async for line in r.aiter_lines():
                    if line:
                        d = json.loads(line)
                        if d.get("status"): log.info(f"  {d['status']}")
            log.info(f"✅ {MODEL_NAME} ready")
        except Exception as e:
            log.warning(f"⚠️ Could not pull model: {e}")

    scheduler = AsyncIOScheduler()
    scheduler.add_job(analyze_pending, "interval", seconds=30)
    scheduler.start()
    log.info("⏰ Scheduler started — analyzing every 30s")

if __name__ == "__main__":
    uvicorn.run("agent:app", host="0.0.0.0", port=5050, reload=True)
