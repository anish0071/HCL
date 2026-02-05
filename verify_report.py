import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from app.tools.forensics import canonicalize


ROOT = Path(__file__).resolve().parent
PUBLIC_KEY_PATH = ROOT / "app" / "keys" / "public_key.pem"
REPORT_PATH = ROOT / "app" / "forensic_report.json"


def verify_latest():
    if not PUBLIC_KEY_PATH.exists():
        print(f"Public key not found at {PUBLIC_KEY_PATH}")
        return False

    if not REPORT_PATH.exists():
        print(f"Forensic report not found at {REPORT_PATH}")
        return False

    with PUBLIC_KEY_PATH.open("rb") as fh:
        public_key = serialization.load_pem_public_key(fh.read())

    raw = REPORT_PATH.read_text(encoding="utf-8")
    try:
        reports = json.loads(raw)
    except Exception as e:
        print("Failed to parse forensic_report.json:", e)
        return False

    if not isinstance(reports, list) or len(reports) == 0:
        print("No reports found in forensic_report.json")
        return False

    latest = reports[-1]
    data = latest.get("data")
    signature_b64 = latest.get("signature")
    if data is None or signature_b64 is None:
        print("Latest report missing 'data' or 'signature' fields")
        return False

    # Canonicalize JSON matching how it was signed (sorted keys, compact separators)
    # Canonicalize JSON using shared helper
    canonical = canonicalize(data)
    signature = base64.b64decode(signature_b64)

    try:
        public_key.verify(
            signature,
            canonical.encode("utf-8"),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        print("Signature verified: OK")
        return True
    except Exception as e:
        print("Signature verification failed:", e)
        return False


if __name__ == "__main__":
    verify_latest()
