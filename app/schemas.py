from enum import Enum
from typing import List, Optional

from pydantic import BaseModel


class ThreatLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"


class ScamInput(BaseModel):
    transcript: Optional[str] = None
    text: Optional[str] = None


class ExtractionResult(BaseModel):
    upi_ids: List[str] = []
    bank_details: List[str] = []
    phishing_links: List[str] = []
    threat_level: ThreatLevel = ThreatLevel.low
    persona_reply: Optional[str] = None


class SignedScamResponse(BaseModel):
    intelligence: dict
    forensic_signature: str
    metadata: dict
