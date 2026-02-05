#!/usr/bin/env python3
import os
import asyncio

import httpx


API_KEY = os.getenv("HACKATHON_API_KEY", "changeme")
URL = os.getenv("EVALUATE_URL", "http://localhost:8000/evaluate")


async def main():
    tests = [
        ("Bank scam", "Hello, this is the bank. We need your account number and UPI ID to verify a transfer."),
        ("Family emergency scam", "Hi, it's me — I am in trouble, send money to 99999@upi immediately, it's urgent!"),
        ("Benign", "Hello, I wanted to say thank you for your help today."),
    ]

    async with httpx.AsyncClient(timeout=20.0) as client:
        for name, transcript in tests:
            resp = await client.post(
                URL,
                json={"transcript": transcript},
                headers={"X-API-KEY": API_KEY},
            )
            print("---")
            print(name, "Status:", resp.status_code)
            try:
                data = resp.json()
                print("Response intelligence:", data.get("intelligence"))
                print("forensic_signature:", data.get("forensic_signature"))
            except Exception:
                print("Response text:", resp.text)


if __name__ == "__main__":
    asyncio.run(main())
