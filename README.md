# Agentic AI Honeypot — FastAPI Boilerplate

Minimal FastAPI project scaffold for the hackathon.

Quick start

1. Create a virtual environment and install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. Copy `.env.example` to `.env` and set keys.

3. Run the app:

```bash
uvicorn app.main:app --reload
```

4. In another terminal, run the test client (reads `HACKATHON_API_KEY` from env):

```bash
export HACKATHON_API_KEY=your_hackathon_api_key
python scripts/test_client.py
```

Files added

- `app/schemas.py` — Pydantic models
- `app/core/config.py` — Pydantic settings
- `app/auth.py` — API key dependency
- `app/main.py` — FastAPI app with `/evaluate`
- `.env.example` — example environment variables
- `requirements.txt` — dependencies
- `scripts/test_client.py` — simple test client
