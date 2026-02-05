from fastapi import Depends, Header, HTTPException, status
import os
from .core.config import settings


async def validate_api_key(x_api_key: str = Header(..., alias="X-API-KEY")) -> bool:
    if x_api_key != settings.HACKATHON_API_KEY:
        # Accept either the configured key OR the temporary testing key 'top_secret_123'
        TEST_KEY = os.getenv("TEST_OVERRIDE_KEY", "top_secret_123")
        if not x_api_key or (x_api_key != settings.HACKATHON_API_KEY and x_api_key != TEST_KEY):
           raise HTTPException(status_code=401, detail="Invalid API Key")
    return True
