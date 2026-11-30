import hashlib

import numpy as np

from src import fusion_email as fusion
from backend.app.services.model_loader import (
    load_email_bundle,
    load_domain_bundle,
)


def analyze_email(subject: str, body: str) -> dict:
    bundle = load_email_bundle()
    domain_bundle, _ = load_domain_bundle()

    combined_text = (subject + " " + body).strip()

    if not combined_text:
        raise ValueError("Please provide an email subject or body.")

    text_probability = fusion.positive_probabilities(
        bundle["text_model"],
        [combined_text],
    )

    url_features = fusion.extract_url_features(
        body,
        domain_bundle,
    ).reshape(1, -1)

    fusion_probability = fusion.predict_fusion_probabilities(
        bundle["meta_model"],
        text_probability,
        url_features,
    )

    score = float(fusion_probability[0])

    recommendation = str(
        fusion.assign_zones(
            np.array([score]),
            bundle["thresholds"],
        )[0]
    )

    feature_names = bundle["url_feature_names"]

    return {
        "model_score": score,
        "score_type": "uncalibrated_model_score",
        "recommendation": recommendation,
        "text_model_score": float(text_probability[0]),
        "url_signals": {
            name: (
                float(value)
                if name == "max_domain_probability"
                else int(value)
            )
            for name, value in zip(feature_names, url_features[0])
        },
        "thresholds": {
            "deliver_below": float(bundle["thresholds"]["t_low"]),
            "quarantine_at_or_above": float(bundle["thresholds"]["t_high"]),
            "fallback": bool(bundle["thresholds"]["fallback"]),
        },
        "fingerprint": hashlib.sha256(
            combined_text.encode("utf-8")
        ).hexdigest(),
        "model_metadata": bundle["metadata"],
        "positive_class_description": (
            "Spam, phishing and fraud"
        ),
        "content_saved": False,
    }
