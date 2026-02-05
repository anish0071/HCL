from typing import Any, Dict
import time
from datetime import datetime

from fastapi import FastAPI, Depends

from .schemas import ScamInput, SignedScamResponse
from .auth import validate_api_key
from .agents.orchestrator import get_humanized_response
from .tools.forensics import sign_intelligence
from .tools.forensics import _ensure_keys, PUBLIC_KEY_PATH
import os
from fastapi import Request


app = FastAPI(title="Agentic AI Honeypot", version="0.1.0")


@app.on_event("startup")
async def startup_event():
    # Ensure RSA keys exist on startup so signing won't fail on first request
    try:
        _ensure_keys()
    except Exception:
        pass


@app.post("/evaluate", response_model=SignedScamResponse)
async def evaluate(payload: ScamInput, verify_api_key: bool = Depends(validate_api_key)) -> Dict[str, Any]:
    start = time.monotonic()

    # Determine transcript text (accept `transcript` or `text`, fallback to default)
    transcript_text = payload.transcript or getattr(payload, "text", None) or "Test message"

    # Get humanized LLM extraction/response
    result = await get_humanized_response(transcript_text)
    intelligence = result.get("intelligence")

    # Sign the intelligence for chain-of-custody
    report = sign_intelligence(intelligence if intelligence is not None else {"raw": ""})
    forensic_signature = report.get("signature")

    end = time.monotonic()
    processing_time = end - start

    # include public key string for verifiability (created on startup)
    try:
        public_key_pem = PUBLIC_KEY_PATH.read_text(encoding="utf-8")
    except Exception:
        public_key_pem = ""

    metadata = {
        "processing_time": processing_time,
        "model_used": "gemini-1.5-flash",
        "timestamp": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "public_key": public_key_pem,
    }

    return {"intelligence": intelligence, "forensic_signature": forensic_signature, "metadata": metadata}
