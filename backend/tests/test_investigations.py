import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.db.base import Base
from backend.app.db.session import get_db
from backend.app.db.models import User, Investigation, DecisionEvent
from backend.app.core.security import create_access_token


@pytest.fixture
def test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()

    yield db

    db.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def client(test_db):
    def override_get_db():
        yield test_db

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def make_user(db, email, is_admin=False):
    user = User(
        email=email,
        hashed_password="test-password-hash",
        is_active=True,
        is_admin=is_admin,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def auth_headers(user):
    token, _ = create_access_token(user.id)
    return {"Authorization": f"Bearer {token}"}


def make_investigation(db, owner_id, fingerprint):
    item = Investigation(
        owner_user_id=owner_id,
        email_fingerprint=fingerprint,
        model_score=0.82,
        model_recommendation="Quarantine",
        url_count=2,
        ip_url_count=1,
        shortener_count=0,
        created_at="2026-11-30T10:00:00+00:00",
        source="application",
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


def fake_analysis(subject, body):
    return {
        "model_score": 0.82,
        "score_type": "uncalibrated_model_score",
        "recommendation": "Quarantine",
        "text_model_score": 0.79,
        "url_signals": {
            "url_count": 2,
            "ip_url_count": 1,
            "shortener_count": 0,
            "has_at_symbol": 0,
            "max_domain_probability": 0.72,
        },
        "thresholds": {
            "deliver_below": 0.2,
            "quarantine_at_or_above": 0.7,
            "fallback": False,
        },
        "fingerprint": "a" * 64,
        "model_metadata": {},
        "positive_class_description": "Spam, phishing and fraud",
        "content_saved": False,
    }


def test_saving_investigation_requires_login(client):
    response = client.post(
        "/api/email/investigations",
        json={"subject": "Test", "body": "Test body"},
    )
    assert response.status_code == 401


def test_saved_investigation_does_not_store_email_content(
    client, test_db, monkeypatch
):
    from backend.app.api import investigation_routes

    monkeypatch.setattr(investigation_routes, "analyze_email", fake_analysis)
    user = make_user(test_db, "owner@example.com")

    response = client.post(
        "/api/email/investigations",
        headers=auth_headers(user),
        json={
            "subject": "Private subject text",
            "body": "Private email body text",
        },
    )

    assert response.status_code == 201
    data = response.json()

    assert data["content_saved"] is False
    assert data["investigation"]["email_fingerprint"] == "a" * 64
    assert data["investigation"]["url_count"] == 2
    assert data["investigation"]["ip_url_count"] == 1
    assert "Private subject text" not in response.text
    assert "Private email body text" not in response.text

    saved = test_db.query(Investigation).one()
    events = test_db.query(DecisionEvent).all()

    assert saved.owner_user_id == user.id
    assert len(events) == 1
    assert events[0].event_type == "Model analysis"
    assert events[0].actor_user_id == user.id


def test_users_only_see_their_own_investigations(client, test_db):
    first_user = make_user(test_db, "first@example.com")
    second_user = make_user(test_db, "second@example.com")

    own_item = make_investigation(test_db, first_user.id, "1" * 64)
    make_investigation(test_db, second_user.id, "2" * 64)

    response = client.get(
        "/api/investigations",
        headers=auth_headers(first_user),
    )

    assert response.status_code == 200
    items = response.json()["items"]
    assert len(items) == 1
    assert items[0]["id"] == own_item.id
    assert items[0]["email_fingerprint"] == "1" * 64


def test_override_appends_event_without_changing_original_decision(
    client, test_db
):
    user = make_user(test_db, "reviewer@example.com")
    item = make_investigation(test_db, user.id, "3" * 64)

    original_score = item.model_score
    original_recommendation = item.model_recommendation

    response = client.post(
        f"/api/investigations/{item.id}/override",
        headers=auth_headers(user),
        json={
            "decision": "Review",
            "reason": "Manual review found insufficient evidence.",
        },
    )

    assert response.status_code == 201
    event = response.json()["event"]

    assert event["event_type"] == "Human override"
    assert event["final_decision"] == "Review"
    assert event["model_score"] == original_score
    assert event["model_recommendation"] == original_recommendation
    assert event["actor_user_id"] == user.id

    test_db.refresh(item)
    events = (
        test_db.query(DecisionEvent)
        .filter(DecisionEvent.investigation_id == item.id)
        .order_by(DecisionEvent.id)
        .all()
    )

    assert item.model_score == original_score
    assert item.model_recommendation == original_recommendation
    assert len(events) == 1
    assert events[0].event_type == "Human override"
    assert events[0].final_decision == "Review"


def test_user_cannot_override_another_users_investigation(client, test_db):
    owner = make_user(test_db, "owner2@example.com")
    other_user = make_user(test_db, "other@example.com")
    item = make_investigation(test_db, owner.id, "4" * 64)

    response = client.post(
        f"/api/investigations/{item.id}/override",
        headers=auth_headers(other_user),
        json={
            "decision": "Deliver",
            "reason": "This should not be allowed.",
        },
    )

    assert response.status_code == 404
    assert test_db.query(DecisionEvent).count() == 0


def test_override_requires_a_valid_reason(client, test_db):
    user = make_user(test_db, "reason@example.com")
    item = make_investigation(test_db, user.id, "5" * 64)

    response = client.post(
        f"/api/investigations/{item.id}/override",
        headers=auth_headers(user),
        json={"decision": "Deliver", "reason": "No"},
    )

    assert response.status_code == 422
    assert test_db.query(DecisionEvent).count() == 0


def test_admin_audit_is_admin_only(client, test_db):
    normal_user = make_user(test_db, "normal@example.com")
    admin_user = make_user(test_db, "admin@example.com", is_admin=True)

    denied = client.get(
        "/api/admin/audit",
        headers=auth_headers(normal_user),
    )
    assert denied.status_code == 403

    allowed = client.get(
        "/api/admin/audit",
        headers=auth_headers(admin_user),
    )
    assert allowed.status_code == 200
    assert allowed.json()["limit"] == 500


def test_listing_investigations_requires_login(client):
    response = client.get("/api/investigations")
    assert response.status_code == 401


def test_admin_audit_requires_login(client):
    response = client.get("/api/admin/audit")
    assert response.status_code == 401


def test_override_reason_is_preserved_in_event(client, test_db):
    user = make_user(test_db, "reason-check@example.com")
    item = make_investigation(test_db, user.id, "6" * 64)
    reason = "Manual review confirmed suspicious sender behavior."

    response = client.post(
        f"/api/investigations/{item.id}/override",
        headers=auth_headers(user),
        json={"decision": "Review", "reason": reason},
    )

    assert response.status_code == 201
    event = response.json()["event"]
    assert event["override_reason"] == reason
    assert event["actor_user_id"] == user.id

    saved_event = test_db.query(DecisionEvent).one()
    assert saved_event.override_reason == reason


def test_multiple_overrides_append_events_and_preserve_model_analysis(
    client, test_db
):
    user = make_user(test_db, "multiple-overrides@example.com")
    item = make_investigation(test_db, user.id, "7" * 64)

    original_score = item.model_score
    original_recommendation = item.model_recommendation

    decisions = [
        ("Review", "First independent review."),
        ("Deliver", "Second review after additional context."),
    ]

    for decision, reason in decisions:
        response = client.post(
            f"/api/investigations/{item.id}/override",
            headers=auth_headers(user),
            json={"decision": decision, "reason": reason},
        )
        assert response.status_code == 201
        assert response.json()["event"]["final_decision"] == decision

    test_db.refresh(item)

    events = (
        test_db.query(DecisionEvent)
        .filter(DecisionEvent.investigation_id == item.id)
        .order_by(DecisionEvent.id)
        .all()
    )

    assert len(events) == 2
    assert [event.final_decision for event in events] == ["Review", "Deliver"]
    assert [event.override_reason for event in events] == [
        "First independent review.",
        "Second review after additional context.",
    ]
    assert all(event.event_type == "Human override" for event in events)
    assert item.model_score == original_score
    assert item.model_recommendation == original_recommendation
