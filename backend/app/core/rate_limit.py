from slowapi import Limiter
from slowapi.util import get_remote_address

from backend.app.core.config import RATE_LIMIT_STORAGE_URI

limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=RATE_LIMIT_STORAGE_URI,
    headers_enabled=True,
)
