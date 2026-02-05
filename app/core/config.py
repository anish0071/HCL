import os

try:
    from pydantic import BaseSettings

    class Settings(BaseSettings):
        GEMINI_API_KEY: str
        HACKATHON_API_KEY: str

        class Config:
            env_file = ".env"
            env_file_encoding = "utf-8"

    settings = Settings()
except Exception:
    try:
        from pydantic_settings import BaseSettings

        class Settings(BaseSettings):
            GEMINI_API_KEY: str
            HACKATHON_API_KEY: str

            model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}

        settings = Settings()
    except Exception:
        # Fallback: simple environment-backed settings for environments without pydantic
        class Settings:
            def __init__(self):
                self.GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
                self.HACKATHON_API_KEY = os.getenv("HACKATHON_API_KEY")

        settings = Settings()
