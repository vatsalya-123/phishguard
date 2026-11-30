from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session, joinedload

from backend.app.api.dependencies import get_current_user, get_current_admin
from backend.app.db.models import User, Investigation, DecisionEvent
from backend.app.db.session import get_db
from backend.app.schemas.investigations import (
    SavedEmailAnalysisRequest,
    OverrideRequest,
)
from backend.app.services.email_service import analyze_email
from backend.app.services.investigation_service import (
    save_email_investigation,
    create_human_override,
)

router = APIRouter(prefix="/api", tags=["Investigations"])


def _event_dict(event: DecisionEvent) -> dict:
    return {
        "id": event.id,
        "event_type": event.event_type,
        "model_score": event.model_score,
        "model_recommendation": event.model_recommendation,
        "final_decision": event.final_decision,
        "override_reason": event.override_reason,
        "actor_user_id": event.actor_user_id,
        "occurred_at": event.occurred_at,
    }


def _investigation_dict(item: Investigation, include_events: bool = False) -> dict:
    result = {
        "id": item.id,
        "email_fingerprint": item.email_fingerprint,
        "model_score": item.model_score,
        "model_recommendation": item.model_recommendation,
        "url_count": item.url_count,
        "ip_url_count": item.ip_url_count,
        "shortener_count": item.shortener_count,
        "created_at": item.created_at,
        "source": item.source,
    }
    if include_events:
        result["events"] = [_event_dict(event) for event in item.events]
    return result


@router.post("/email/investigations", status_code=status.HTTP_201_CREATED)
def create_email_investigation(
    payload: SavedEmailAnalysisRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not (payload.subject or payload.body):
        raise HTTPException(status_code=422, detail="Provide an email subject or body.")

    try:
        analysis = analyze_email(payload.subject, payload.body)
        investigation = save_email_investigation(db, current_user.id, analysis)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Required model artifacts are unavailable.")
    except Exception:
        db.rollback()
        raise HTTPException(status_code=500, detail="Investigation could not be saved.")

    return {
        "investigation": _investigation_dict(investigation),
        "analysis": analysis,
        "content_saved": False,
        "message": "Analysis metadata saved. Original email content was not stored.",
    }


@router.get("/investigations")
def list_my_investigations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    items = (
        db.query(Investigation)
        .options(joinedload(Investigation.events))
        .filter(Investigation.owner_user_id == current_user.id)
        .order_by(Investigation.id.desc())
        .all()
    )
    return {"items": [_investigation_dict(item, include_events=True) for item in items]}


@router.post("/investigations/{investigation_id}/override", status_code=status.HTTP_201_CREATED)
def override_investigation(
    investigation_id: int,
    payload: OverrideRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    investigation = (
        db.query(Investigation)
        .filter(
            Investigation.id == investigation_id,
            Investigation.owner_user_id == current_user.id,
        )
        .first()
    )
    if investigation is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    event = create_human_override(
        db=db,
        investigation=investigation,
        user_id=current_user.id,
        decision=payload.decision,
        reason=payload.reason,
    )
    return {
        "event": _event_dict(event),
        "message": "Human decision recorded as a new audit event. Original model analysis was preserved.",
    }


@router.get("/admin/audit")
def admin_audit(
    db: Session = Depends(get_db),
    admin_user: User = Depends(get_current_admin),
):
    events = (
        db.query(DecisionEvent)
        .order_by(DecisionEvent.id.desc())
        .limit(500)
        .all()
    )
    return {
        "items": [
            {
                **_event_dict(event),
                "investigation_id": event.investigation_id,
                "email_fingerprint": event.email_fingerprint,
            }
            for event in events
        ],
        "limit": 500,
    }
