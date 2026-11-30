import pytest
from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["name"] == "PhishGuard API"


def test_health_endpoint():
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_model_status():
    response = client.get("/api/models")

    assert response.status_code == 200

    data = response.json()

    assert data["email_model"]["available"] is True
    assert data["url_model"]["available"] is True
    assert len(data["email_model"]["url_features"]) == 5
    assert data["url_model"]["feature_count"] == 22


def test_email_analysis():
    response = client.post(
        "/api/email/analyze",
        json={
            "subject": "Urgent: Verify your account immediately",
            "body": (
                "Your account requires verification. "
                "Please visit https://example.com/account to continue."
            ),
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert 0 <= data["model_score"] <= 1
    assert 0 <= data["text_model_score"] <= 1
    assert data["recommendation"] in {"Deliver", "Review", "Quarantine"}
    assert len(data["url_signals"]) == 5
    assert data["content_saved"] is False


def test_url_analysis():
    response = client.post(
        "/api/urls/analyze",
        json={"url": "https://example.com/login"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["hostname"] == "example.com"
    assert data["registered_domain"] == "example.com"
    assert len(data["features"]) == 22
    assert data["website_visited"] is False
    assert data["redirects_followed"] is False
    assert data["recommendation"] in {"Deliver", "Review", "Quarantine"}


def test_empty_email_is_rejected():
    response = client.post(
        "/api/email/analyze",
        json={"subject": " ", "body": " "},
    )

    assert response.status_code == 422


def test_empty_url_is_rejected():
    response = client.post(
        "/api/urls/analyze",
        json={"url": ""},
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/file",
        "javascript://example.com/alert",
    ],
)
def test_unsupported_url_schemes_are_rejected(url):
    response = client.post("/api/urls/analyze", json={"url": url})

    assert response.status_code == 422
    assert "HTTP and HTTPS" in response.json()["detail"]


def test_malformed_url_port_is_rejected():
    response = client.post(
        "/api/urls/analyze",
        json={"url": "https://example.com:99999/login"},
    )

    assert response.status_code == 422


def test_ip_address_url_is_sent_for_human_review():
    response = client.post(
        "/api/urls/analyze",
        json={"url": "http://192.0.2.1/login"},
    )

    assert response.status_code == 200
    data = response.json()

    assert data["hostname"] == "192.0.2.1"
    assert data["is_ip_host"] is True
    assert data["domain_score"] is None
    assert data["recommendation"] == "Review"


def test_url_without_scheme_is_accepted():
    response = client.post(
        "/api/urls/analyze",
        json={"url": "example.com/login"},
    )

    assert response.status_code == 200
    assert response.json()["hostname"] == "example.com"
