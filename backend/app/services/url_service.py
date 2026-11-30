from src import url_scanner

from backend.app.services.model_loader import load_domain_bundle


def analyze_url(raw_url: str) -> dict:
    bundle, thresholds = load_domain_bundle()

    result = url_scanner.inspect_url(
        raw_url,
        bundle,
        thresholds,
    )

    return {
        **result,
        "score_type": (
            "uncalibrated_domain_model_score"
            if result["domain_score"] is not None
            else "not_available"
        ),
        "inspection_mode": "URL structure and registered-domain model",
        "website_visited": False,
        "redirects_followed": False,
    }
