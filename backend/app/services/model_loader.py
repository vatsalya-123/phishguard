import json
from functools import lru_cache

import joblib

from backend.app.core.config import (
    EMAIL_MODEL_PATH,
    DOMAIN_MODEL_PATH,
    DOMAIN_THRESHOLDS_PATH,
)


@lru_cache(maxsize=1)
def load_email_bundle():
    if not EMAIL_MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Email model artifact not found: {EMAIL_MODEL_PATH}"
        )

    bundle = joblib.load(EMAIL_MODEL_PATH)

    required = {
        "text_model",
        "meta_model",
        "thresholds",
        "metadata",
        "url_feature_names",
    }

    if not isinstance(bundle, dict) or not required.issubset(bundle):
        raise ValueError("The email model artifact has an invalid structure.")

    thresholds = bundle["thresholds"]

    if not {"t_low", "t_high", "fallback"}.issubset(thresholds):
        raise ValueError("The email model thresholds are incomplete.")

    if not (
        0 <= float(thresholds["t_low"])
        <= float(thresholds["t_high"])
        <= 1
    ):
        raise ValueError("The email model thresholds are invalid.")

    if len(bundle["url_feature_names"]) != 5:
        raise ValueError("Unexpected email URL feature configuration.")

    return bundle


@lru_cache(maxsize=1)
def load_domain_bundle():
    if not DOMAIN_MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Domain model artifact not found: {DOMAIN_MODEL_PATH}"
        )

    if not DOMAIN_THRESHOLDS_PATH.is_file():
        raise FileNotFoundError(
            f"Domain thresholds not found: {DOMAIN_THRESHOLDS_PATH}"
        )

    bundle = joblib.load(DOMAIN_MODEL_PATH)

    if not isinstance(bundle, dict) or not {
        "vectorizer", "model"
    }.issubset(bundle):
        raise ValueError("The domain model artifact has an invalid structure.")

    if 1 not in list(bundle["model"].classes_):
        raise ValueError("The domain model has no positive class.")

    with DOMAIN_THRESHOLDS_PATH.open("r", encoding="utf-8") as file:
        thresholds = json.load(file)

    if not {"t_low", "t_high"}.issubset(thresholds):
        raise ValueError("The domain thresholds are incomplete.")

    if not (
        0 <= float(thresholds["t_low"])
        <= float(thresholds["t_high"])
        <= 1
    ):
        raise ValueError("The domain thresholds are invalid.")

    return bundle, thresholds


def model_status():
    email = load_email_bundle()
    domain, _ = load_domain_bundle()

    return {
        "email_model": {
            "available": True,
            "type": email["metadata"].get("model_type"),
            "training_rows": email["metadata"].get("training_rows"),
            "training_sources": email["metadata"].get("training_sources"),
            "positive_classes": email["metadata"].get("positive_kinds"),
            "url_features": email["url_feature_names"],
        },
        "url_model": {
            "available": True,
            "type": "Standalone domain classification model",
            "classes": [int(value) for value in domain["model"].classes_],
            "feature_count": 22,
        },
    }
