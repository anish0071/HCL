import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

from app.tools.forensics import sign_intelligence, canonicalize


ROOT = Path(__file__).resolve().parents[1]


def _load_public_key():
    pub_path = ROOT / "app" / "keys" / "public_key.pem"
    assert pub_path.exists(), f"Public key not found at {pub_path}"
    with pub_path.open("rb") as fh:
        return serialization.load_pem_public_key(fh.read())


def test_sign_and_verify_cycle():
    data = {"upi_ids": ["alice@upi"], "phishing_links": [], "note": "test"}
    report = sign_intelligence(data)
    signature_b64 = report.get("signature")
    assert signature_b64

    public_key = _load_public_key()
    canonical = canonicalize(report["data"])
    signature = base64.b64decode(signature_b64)

    # Should not raise
    public_key.verify(
        signature,
        canonical.encode("utf-8"),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def test_signature_tampering():
    data = {"upi_ids": ["alice@upi"], "phishing_links": [], "note": "test"}
    report = sign_intelligence(data)
    signature_b64 = report.get("signature")
    assert signature_b64

    # Tamper with data
    tampered = dict(report["data"])  # shallow copy
    if "upi_ids" in tampered and isinstance(tampered["upi_ids"], list):
        tampered["upi_ids"][0] = "bob@upi"
    else:
        tampered["upi_ids"] = ["bob@upi"]

    public_key = _load_public_key()
    canonical = canonicalize(tampered)
    signature = base64.b64decode(signature_b64)

    with pytest.raises(InvalidSignature):
        public_key.verify(
            signature,
            canonical.encode("utf-8"),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
