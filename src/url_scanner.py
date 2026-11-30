from urllib.parse import urlsplit
import ipaddress
import re

import joblib
import numpy as np
import tldextract

from .url_features import extract, FEATURES

ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "models" / "domain_model.joblib"
THRESHOLD_PATH = ROOT / "models" / "thresholds.json"

EXT = tldextract.TLDExtract(suffix_list_urls=())


def load_scanner():
    bundle = joblib.load(MODEL_PATH)

    if not isinstance(bundle, dict) or not {"vectorizer", "model"}.issubset(bundle):
        raise ValueError("Invalid domain model bundle.")

    import json
    with THRESHOLD_PATH.open("r", encoding="utf-8") as file:
        thresholds = json.load(file)

    if not {"t_low", "t_high"}.issubset(thresholds):
        raise ValueError("Invalid domain thresholds.")

    return bundle, thresholds


def inspect_url(raw_url, bundle, thresholds):
    raw_url = str(raw_url).strip()

    if not raw_url:
        raise ValueError("Please enter a URL.")

    if re.search(r"[\s<>\"']", raw_url):
        raise ValueError("The URL contains invalid whitespace or characters.")

    normalized = raw_url
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", normalized):
        normalized = "http://" + normalized

    try:
        parsed = urlsplit(normalized)

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        host = (parsed.hostname or "").lower()
        _ = parsed.port

    except ValueError as exc:
        if str(exc) == "Only HTTP and HTTPS URLs are supported.":
            raise
        raise ValueError("The URL format is invalid.") from exc

    if not host:
        raise ValueError("No valid hostname was found.")

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        registered_domain = None
        domain_score = None
        recommendation = "Review"
    else:
        extracted = EXT(host)
        registered_domain = (
            extracted.registered_domain if extracted.suffix else ""
        )

        if not registered_domain:
            domain_score = None
            recommendation = "Review"
        else:
            vector = bundle["vectorizer"].transform([registered_domain])
            model = bundle["model"]
            positive_index = list(model.classes_).index(1)
            domain_score = float(
                model.predict_proba(vector)[0][positive_index]
            )

            if domain_score < thresholds["t_low"]:
                recommendation = "Deliver"
            elif domain_score >= thresholds["t_high"]:
                recommendation = "Quarantine"
            else:
                recommendation = "Review"

    features = extract(normalized)

    return {
        "url": raw_url,
        "hostname": host,
        "registered_domain": registered_domain,
        "domain_score": domain_score,
        "recommendation": recommendation,
        "features": features,
        "is_ip_host": is_ip,
    }
