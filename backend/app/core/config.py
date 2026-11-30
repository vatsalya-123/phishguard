from pathlib import Path
import os
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(PROJECT_ROOT / ".env")
MODEL_DIR = PROJECT_ROOT / "models"

EMAIL_MODEL_PATH = MODEL_DIR / "email_fusion_model.joblib"
DOMAIN_MODEL_PATH = MODEL_DIR / "domain_model.joblib"
DOMAIN_THRESHOLDS_PATH = MODEL_DIR / "thresholds.json"

APP_NAME = "PhishGuard API"
API_VERSION = "1.0.0"

APP_ENV = os.getenv("APP_ENV", "development").lower()
RATE_LIMIT_STORAGE_URI = os.getenv("RATE_LIMIT_STORAGE_URI", "memory://")

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "PHISHGUARD_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173"
    ).split(",")
    if origin.strip()
]

MAX_EMAIL_SUBJECT_LENGTH = 500
MAX_EMAIL_BODY_LENGTH = 100_000
MAX_URL_LENGTH = 4_096

DEFAULT_DATABASE_PATH = PROJECT_ROOT / "backend" / "phishguard.db"
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
)

# Local development fallback only. Production must provide a strong secret.
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
JWT_ACCESS_TOKEN_MINUTES = int(os.getenv("JWT_ACCESS_TOKEN_MINUTES", "20"))
JWT_ISSUER = "phishguard-api"
JWT_AUDIENCE = "phishguard-client"

if len(JWT_SECRET_KEY) < 32:
    raise RuntimeError("A strong JWT_SECRET_KEY of at least 32 characters is required.")
