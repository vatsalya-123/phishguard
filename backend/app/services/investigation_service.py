from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.app.db.models import Investigation, DecisionEvent


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _url_counts(url_signals: dict) -> dict:
    return {
        "url_count": int(url_signals.get("url_count", 0)),
        "ip_url_count": int(url_signals.get("ip_url_count", 0)),
        "shortener_count": int(url_signals.get("shortener_count", 0)),
    }


def save_email_investigation(db: Session, user_id: int, analysis: dict) -> Investigation:
    counts = _url_counts(analysis["url_signals"])
    now = _utc_now()

    investigation = Investigation(
        owner_user_id=user_id,
        email_fingerprint=analysis["fingerprint"],
        model_score=analysis["model_score"],
        model_recommendation=analysis["recommendation"],
        url_count=counts["url_count"],
        ip_url_count=counts["ip_url_count"],
        shortener_count=counts["shortener_count"],
        created_at=now,
        source="application",
    )
    db.add(investigation)
    db.flush()

    event = DecisionEvent(
        investigation_id=investigation.id,
        actor_user_id=user_id,
        email_fingerprint=analysis["fingerprint"],
        model_score=analysis["model_score"],
        model_recommendation=analysis["recommendation"],
        final_decision=analysis["recommendation"],
        event_type="Model analysis",
        override_reason=None,
        url_count=counts["url_count"],
        ip_url_count=counts["ip_url_count"],
        shortener_count=counts["shortener_count"],
        occurred_at=now,
    )
    db.add(event)
    db.commit()
    db.refresh(investigation)
    return investigation


def create_human_override(
    db: Session,
    investigation: Investigation,
    user_id: int,
    decision: str,
    reason: str,
) -> DecisionEvent:
    event = DecisionEvent(
        investigation_id=investigation.id,
        actor_user_id=user_id,
        email_fingerprint=investigation.email_fingerprint,
        model_score=investigation.model_score,
        model_recommendation=investigation.model_recommendation,
        final_decision=decision,
        event_type="Human override",
        override_reason=reason,
        url_count=investigation.url_count,
        ip_url_count=investigation.ip_url_count,
        shortener_count=investigation.shortener_count,
        occurred_at=_utc_now(),
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event
