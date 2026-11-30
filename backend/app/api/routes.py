from fastapi import APIRouter, HTTPException

from backend.app.schemas.analysis import (
    EmailAnalysisRequest,
    EmailAnalysisResponse,
    URLAnalysisRequest,
    URLAnalysisResponse,
)
from backend.app.services.email_service import analyze_email
from backend.app.services.url_service import analyze_url
from backend.app.services.model_loader import model_status


router = APIRouter(prefix="/api", tags=["PhishGuard"])


@router.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "PhishGuard API",
    }


@router.get("/models")
def models():
    try:
        return model_status()
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="One or more model artifacts are unavailable or invalid.",
        )


@router.post(
    "/email/analyze",
    response_model=EmailAnalysisResponse,
)
def email_analysis(payload: EmailAnalysisRequest):
    if not (payload.subject or payload.body):
        raise HTTPException(
            status_code=422,
            detail="Provide an email subject or body.",
        )

    try:
        return analyze_email(payload.subject, payload.body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except FileNotFoundError:
        raise HTTPException(
            status_code=503,
            detail="Required model artifacts are unavailable.",
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Email analysis failed. No email content was saved.",
        )


@router.post(
    "/urls/analyze",
    response_model=URLAnalysisResponse,
)
def url_analysis(payload: URLAnalysisRequest):
    try:
        return analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except FileNotFoundError:
        raise HTTPException(
            status_code=503,
            detail="Required model artifacts are unavailable.",
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="URL analysis failed.",
        )
