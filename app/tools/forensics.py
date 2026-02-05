import base64
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import NoEncryption


KEY_DIR = Path(__file__).resolve().parent.parent / "keys"
PRIVATE_KEY_PATH = KEY_DIR / "private_key.pem"
PUBLIC_KEY_PATH = KEY_DIR / "public_key.pem"
REPORT_PATH = Path(__file__).resolve().parent.parent / "forensic_report.json"


def _ensure_keys() -> rsa.RSAPrivateKey:
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    if PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists():
        with PRIVATE_KEY_PATH.open("rb") as fh:
            private_key = serialization.load_pem_private_key(fh.read(), password=None)
        return private_key

    # Generate a new 2048-bit RSA key pair
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # Write private key
    with PRIVATE_KEY_PATH.open("wb") as fh:
        fh.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=NoEncryption(),
            )
        )

    # Write public key
    public_key = private_key.public_key()
    with PUBLIC_KEY_PATH.open("wb") as fh:
        fh.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    return private_key


def canonicalize(data: Dict[str, Any]) -> str:
    """Return the canonical JSON string used for signing and verification.

    Uses sorted keys and compact separators to ensure deterministic representation.
    """
    return json.dumps(data, sort_keys=True, separators=(',', ':'))


def sign_intelligence(data: Dict[str, Any]) -> Dict[str, Any]:
    """Sign an intelligence dictionary and append an entry to forensic_report.json.

    Returns the report dict containing: data, timestamp (UTC ISO), and base64-encoded signature.
    """
    private_key = _ensure_keys()

    # Canonical JSON (sorted keys, compact separators)
    canonical = canonicalize(data)

    # Sign using RSASSA-PSS with SHA-256
    signature = private_key.sign(
        canonical.encode("utf-8"),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

    signature_b64 = base64.b64encode(signature).decode("utf-8")
    ts = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

    report = {"data": data, "timestamp": ts, "signature": signature_b64}

    # Append to forensic_report.json as a list of reports
    if REPORT_PATH.exists():
        try:
            existing = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
            if not isinstance(existing, list):
                existing = [existing]
        except Exception:
            existing = []
    else:
        existing = []

    existing.append(report)

    REPORT_PATH.write_text(json.dumps(existing, indent=2), encoding="utf-8")

    return report


def verify_signature(report: Dict[str, Any]) -> bool:
    """Verify a report produced by `sign_intelligence`.

    Expects `report` to contain `data`, `signature` (base64).
    """
    if not PUBLIC_KEY_PATH.exists():
        raise FileNotFoundError("Public key not found; cannot verify signature")

    with PUBLIC_KEY_PATH.open("rb") as fh:
        public_key = serialization.load_pem_public_key(fh.read())

    canonical = canonicalize(report["data"])
    signature = base64.b64decode(report["signature"])

    try:
        public_key.verify(
            signature,
            canonical.encode("utf-8"),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False
