from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from backend.app.core.rate_limit import limiter
from backend.app.api.routes import router
from backend.app.api.auth_routes import router as auth_router
from backend.app.api.investigation_routes import router as investigation_router
from backend.app.core.config import APP_NAME, API_VERSION, ALLOWED_ORIGINS


app = FastAPI(
    title=APP_NAME,
    version=API_VERSION,
    description=(
        "PhishGuard provides research-model-based email and URL risk analysis. "
        "Scores are model outputs and are not calibrated real-world probabilities."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

app.include_router(router)
app.include_router(auth_router)
app.include_router(investigation_router)


@app.get("/")
def root():
    return {
        "name": APP_NAME,
        "version": API_VERSION,
        "documentation": "/docs",
        "health": "/api/health",
    }
