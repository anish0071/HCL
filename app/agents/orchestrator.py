import asyncio
import json
import os
import random
import re
from typing import Any, Dict, Optional

import httpx

try:
    import genai
except Exception:
    try:
        # older package name
        import google.generativeai as genai
    except Exception:
        genai = None

from ..tools.forensics import canonicalize


async def _call_gemini_real(transcript: str) -> Optional[str]:
    # If TEST_MODE is enabled, we don't call a real model (avoids changing safety settings)
    if os.getenv("TEST_MODE", "0") == "1":
        return None

    if genai is None:
        return None
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    # Build a system-level instruction to shape the model's honeypot reply
    system_instruction = (
        "You are a forensic extraction assistant. Given a call transcript, extract and return a JSON object ONLY "
        "with the following keys: `is_scam` (boolean), `scam_type` (string or null), `extracted_entities` (object with "
        "keys `upi_ids`, `links`, `bank_info` — each an array), `honeypot_reply` (string), `confidence_score` (float between 0 and 1), "
        "and `risk_level` (one of LOW, MEDIUM, HIGH, CRITICAL). The `honeypot_reply` should adopt the persona of a "
        "confused but willing victim: wealthy elderly, eager to pay but can't find the button or asks the scammer to explain again, "
        "designed to maximize scammer time-waste. Return strictly valid JSON."
    )

    try:
        # initialize client if using genai library
        if hasattr(genai, "Client"):
            client = genai.Client(api_key=api_key)
            prompt = system_instruction + "\n\nTranscript:\n" + transcript + "\n\nRespond with the required JSON only."
            resp = await client.generate(
                model="gemini-1.5-flash",
                prompt=prompt,
            )
            return getattr(resp, "output", None) or getattr(resp, "text", None)
        else:
            genai.configure(api_key=api_key)
            prompt = system_instruction + "\n\nTranscript:\n" + transcript + "\n\nRespond with the required JSON only."
            response = genai.generate(
                model="gemini-1.5-flash",
                input=prompt,
            )
            if hasattr(response, "candidates") and response.candidates:
                return response.candidates[0].content
            if hasattr(response, "output"):
                return response.output[0].content
            return None
    except Exception:
        return None


def _extract_json_from_text(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        try:
            return json.loads(text)
        except Exception:
            return None
    blob = m.group(0)
    try:
        return json.loads(blob)
    except Exception:
        blob = blob.replace("\'", '"')
        try:
            return json.loads(blob)
        except Exception:
            return None


async def get_humanized_response(transcript: str) -> Dict[str, Any]:
    # If TEST_MODE is enabled, return a deterministic stub so tests can proceed
    if os.getenv("TEST_MODE", "0") == "1":
        # Return a structured intelligence dict matching production expectations
        intelligence = {
            "is_scam": True,
            "scam_type": "UPI Social Engineering",
            "extracted_entities": {
                "upi_ids": ["scam@paytm"],
                "links": [],
                "bank_info": [],
            },
            "honeypot_reply": "Oh dear, I really want to help you with the 500, but I'm a bit confused. Is the UPI button the blue one or the green one? My grandson usually helps me with this...",
            "confidence_score": 0.98,
            "risk_level": "CRITICAL",
        }
        return {"intelligence": intelligence, "simulated_delay_seconds": 0.0}

    llm_task = asyncio.create_task(_call_gemini_real(transcript))
    words = len(transcript.split())
    think_time = min(3.0, 0.05 * words) + random.uniform(1.0, 2.0)
    await asyncio.sleep(think_time)

    text = await llm_task
    parsed = _extract_json_from_text(text) if text else None
    if parsed and isinstance(parsed, dict):
        intelligence = parsed
        if "entities" not in intelligence and "extracted_entities" in intelligence:
            intelligence["entities"] = intelligence.pop("extracted_entities")
        if "threat_level" not in intelligence and "risk" in intelligence:
            intelligence["threat_level"] = intelligence.pop("risk")
        return {"intelligence": intelligence, "simulated_delay_seconds": think_time}

    # Fallback naive reply for failures
    intelligence = {
        "summary": "Could not extract structured info; provided raw transcript.",
        "raw": transcript,
        "entities": [],
        "threat_level": "unknown",
    }
    return {"intelligence": intelligence, "simulated_delay_seconds": think_time}
