from pathlib import Path
import argparse
import hashlib
import json
import gc
import ipaddress
import re
import sys
import warnings
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import tldextract

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")

RAW_DIR = Path("data/raw/emails")
REPORT_DIR = Path("reports")
MODEL_DIR = Path("models")
CHECKPOINT_DIR = REPORT_DIR / "day7_checkpoints"

REPORT_PATH = REPORT_DIR / "day7_fusion.txt"
MODEL_PATH = MODEL_DIR / "email_fusion_model.joblib"
DOMAIN_MODEL_PATH = MODEL_DIR / "domain_model.joblib"

CORPORA = {
    "CEAS_08.csv": ("CEAS_08", "spam"),
    "Enron.csv": ("Enron", "spam"),
    "Ling.csv": ("Ling", "spam"),
    "Nazario.csv": ("Nazario", "phishing"),
    "Nigerian_Fraud.csv": ("Nigerian_Fraud", "fraud"),
    "SpamAssasin.csv": ("SpamAssasin", "spam"),
}

MIXED_SOURCES = [
    "CEAS_08",
    "Enron",
    "Ling",
    "SpamAssasin",
]

POSITIVE_ONLY_SOURCES = [
    "Nazario",
    "Nigerian_Fraud",
]

RANDOM_STATE = 42
PRECISION_TARGET = 0.99
RECALL_TARGET = 0.98
FPR_TARGET = 0.01
EXPERIMENT_VERSION = "day7-fusion-v1"

URL_FEATURE_NAMES = [
    "url_count",
    "ip_url_count",
    "shortener_count",
    "has_at_symbol",
    "max_domain_probability",
]

URL_PATTERN = re.compile(
    r"""(?:https?://|www\.)[^\s<>"')\]]+""",
    flags=re.IGNORECASE,
)

EXT = tldextract.TLDExtract(suffix_list_urls=())

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
}


def experiment_fingerprint():
    digest = hashlib.sha256()
    digest.update(EXPERIMENT_VERSION.encode("utf-8"))
    digest.update(repr((CORPORA, MIXED_SOURCES, POSITIVE_ONLY_SOURCES,
                        RANDOM_STATE, PRECISION_TARGET, RECALL_TARGET,
                        FPR_TARGET, URL_FEATURE_NAMES)).encode("utf-8"))

    for filename in sorted(CORPORA):
        file_path = RAW_DIR / filename

        if not file_path.exists():
            raise FileNotFoundError(
                f"Required experiment dataset is missing: {file_path}"
            )

        digest.update(filename.encode("utf-8"))
        with file_path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)

    if not DOMAIN_MODEL_PATH.exists():
        raise FileNotFoundError(DOMAIN_MODEL_PATH)

    with DOMAIN_MODEL_PATH.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


_ACTIVE_FINGERPRINT = None


def get_experiment_fingerprint():
    global _ACTIVE_FINGERPRINT

    if _ACTIVE_FINGERPRINT is None:
        _ACTIVE_FINGERPRINT = experiment_fingerprint()

    return _ACTIVE_FINGERPRINT


def load_checkpoint(path):
    if not path.exists():
        return []

    fingerprint_path = path.with_suffix(".json")

    if not fingerprint_path.exists():
        raise ValueError(
            f"Checkpoint fingerprint missing: {fingerprint_path}. "
            "Move the old checkpoint aside before starting a new run."
        )

    metadata = json.loads(fingerprint_path.read_text(encoding="utf-8"))

    if metadata.get("fingerprint") != get_experiment_fingerprint():
        raise ValueError(
            f"Checkpoint does not match the current experiment: {path}"
        )

    schemas = {
        "mixed_loco.csv": {
            "sources": set(MIXED_SOURCES),
            "columns": {
                "source", "test_rows", "text_roc_auc", "fusion_roc_auc",
                "text_recall_at_1pct_fpr",
                "fusion_recall_at_1pct_fpr", "threshold_fallback",
            },
            "numeric": [
                "test_rows", "text_roc_auc", "fusion_roc_auc",
                "text_recall_at_1pct_fpr",
                "fusion_recall_at_1pct_fpr",
            ],
        },
        "positive_holdouts.csv": {
            "sources": set(POSITIVE_ONLY_SOURCES),
            "columns": {
                "source", "positive_test_rows", "text_detection_rate",
                "fusion_detection_rate", "threshold_fallback",
            },
            "numeric": [
                "positive_test_rows", "text_detection_rate",
                "fusion_detection_rate",
            ],
        },
    }

    if path.name not in schemas:
        raise ValueError(f"Unrecognized checkpoint type: {path.name}")

    schema = schemas[path.name]
    frame = pd.read_csv(path)

    missing = schema["columns"] - set(frame.columns)
    if missing:
        raise ValueError(
            f"Checkpoint is missing required columns: {sorted(missing)}"
        )

    if frame.empty:
        raise ValueError(f"Checkpoint contains no completed results: {path}")

    if frame["source"].isna().any():
        raise ValueError("Checkpoint contains an empty source name.")

    if frame["source"].duplicated().any():
        raise ValueError("Checkpoint contains duplicate holdout sources.")

    unexpected = set(frame["source"]) - schema["sources"]
    if unexpected:
        raise ValueError(
            f"Checkpoint contains unexpected sources: {sorted(unexpected)}"
        )

    if frame["threshold_fallback"].isna().any():
        raise ValueError("Checkpoint contains missing threshold fallback values.")

    for column in schema["numeric"]:
        values = pd.to_numeric(frame[column], errors="coerce")

        if values.isna().any() or not values.map(
            lambda value: float("-inf") < value < float("inf")
        ).all():
            raise ValueError(
                f"Checkpoint contains invalid numeric values in {column}."
            )

        if column.endswith("_rows"):
            if (values <= 0).any() or (values % 1 != 0).any():
                raise ValueError(
                    f"Checkpoint contains invalid row counts in {column}."
                )
        elif ((values < 0) | (values > 1)).any():
            raise ValueError(
                f"Checkpoint metric outside [0, 1]: {column}."
            )

        frame[column] = values

    print(f"Restored {len(frame)} completed holdouts from {path}")
    return frame.to_dict("records")


def save_checkpoint(results, path):
    path.parent.mkdir(parents=True, exist_ok=True)

    fingerprint = get_experiment_fingerprint()
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    metadata_path = path.with_suffix(".json")
    temporary_metadata_path = metadata_path.with_suffix(".json.tmp")

    pd.DataFrame(results).to_csv(temporary_path, index=False)

    temporary_path.replace(path)

    temporary_metadata_path.write_text(
        json.dumps({"fingerprint": fingerprint}, indent=2),
        encoding="utf-8",
    )
    temporary_metadata_path.replace(metadata_path)


def normalize_text(text):
    return " ".join(str(text).lower().split())


def load_data():
    frames = []

    for filename, (source, positive_kind) in CORPORA.items():
        path = RAW_DIR / filename

        if not path.exists():
            raise FileNotFoundError(f"Missing dataset: {path}")

        df = pd.read_csv(
            path,
            encoding="latin-1",
            on_bad_lines="skip",
            low_memory=False,
        )

        subject = (
            df["subject"].fillna("").astype(str)
            if "subject" in df.columns
            else pd.Series("", index=df.index)
        )

        body = (
            df["body"].fillna("").astype(str)
            if "body" in df.columns
            else pd.Series("", index=df.index)
        )

        if "label" not in df.columns:
            raise ValueError(f"Missing label column in {filename}")

        labels = pd.to_numeric(df["label"], errors="coerce")
        valid = labels.isin([0, 1])

        result = pd.DataFrame({
            "body": body[valid],
            "text": (subject[valid] + " " + body[valid]).str.strip(),
            "label": labels[valid].astype(int),
        })

        result = result[result["text"].str.len() > 0].copy()

        result["source"] = source
        result["kind"] = np.where(
            result["label"] == 0,
            "legitimate",
            positive_kind,
        )
        result["normalized"] = result["text"].map(normalize_text)

        before = len(result)
        result = result.drop_duplicates(
            subset=["normalized"],
            keep="first",
        ).copy()

        print(
            f"{source}: {before:,} -> {len(result):,} "
            "after within-corpus deduplication"
        )

        frames.append(result)

    data = pd.concat(frames, ignore_index=True)

    print(f"\nTotal after within-corpus deduplication: {len(data):,}")
    print("\nRows by source:")
    print(data.groupby("source")["label"].agg(["count", "sum"]))

    return data


# Recognize explicit URLs, www links, and bare domain names.
EMAIL_URL_PATTERN = re.compile(
    r"""(?<![A-Za-z0-9@._-])(?:
        (?:https?://|www\.)[^\s<>"']+
        |
        (?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+
        [A-Za-z]{2,63}
        (?::\d{1,5})?
        (?:/[^\s<>"']*)?
    )""",
    flags=re.IGNORECASE | re.VERBOSE,
)


def load_domain_model():
    if not DOMAIN_MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Missing Day 5 domain model: {DOMAIN_MODEL_PATH}"
        )

    bundle = joblib.load(DOMAIN_MODEL_PATH)

    if not isinstance(bundle, dict) or not {
        "vectorizer", "model"
    }.issubset(bundle):
        raise ValueError("Unexpected Day 5 domain-model artifact format")

    return bundle


def extract_url_features(body, domain_bundle):
    urls = EMAIL_URL_PATTERN.findall(str(body))

    ip_count = 0
    shortener_count = 0
    has_at_symbol = 0
    domain_probabilities = []

    vectorizer = domain_bundle["vectorizer"]
    model = domain_bundle["model"]
    positive_index = list(model.classes_).index(1)

    for raw_url in urls:
        url = raw_url.rstrip(".,;:!?)]}")

        if not url:
            continue

        has_at_symbol = max(
            has_at_symbol,
            int("@" in url),
        )

        normalized_url = url
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", normalized_url):
            normalized_url = "http://" + normalized_url

        try:
            parsed = urlsplit(normalized_url)
            host = (parsed.hostname or "").lower()
        except ValueError:
            continue

        if not host:
            continue

        try:
            is_ip = isinstance(
                ipaddress.ip_address(host),
                ipaddress.IPv4Address,
            )
        except ValueError:
            is_ip = False

        if is_ip:
            ip_count += 1
            continue

        if host in SHORTENERS:
            shortener_count += 1

        extracted = EXT(host)
        registered_domain = (
            extracted.registered_domain
            if extracted.suffix
            else ""
        )

        if registered_domain:
            domain_vector = vectorizer.transform([registered_domain])
            probability = model.predict_proba(domain_vector)[0][positive_index]
            domain_probabilities.append(float(probability))

    return np.array([
        len(urls),
        ip_count,
        shortener_count,
        has_at_symbol,
        max(domain_probabilities, default=0.0),
    ], dtype=np.float32)


def build_url_feature_matrix(data, domain_bundle):
    rows = []

    for body in data["body"]:
        rows.append(extract_url_features(body, domain_bundle))

    if not rows:
        return np.empty((0, len(URL_FEATURE_NAMES)), dtype=np.float32)

    return np.vstack(rows).astype(np.float32)



def build_text_model():
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True,
            strip_accents="unicode",
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.98,
            max_features=120000,
            sublinear_tf=True,
            dtype=np.float32,
        )),
        ("classifier", LogisticRegression(
            C=1.0,
            class_weight="balanced",
            max_iter=1000,
            solver="liblinear",
            random_state=RANDOM_STATE,
        )),
    ])


def positive_probabilities(model, texts):
    positive_index = list(model.classes_).index(1)
    return model.predict_proba(texts)[:, positive_index]


def fit_text_model(train_data):
    model = build_text_model()
    model.fit(train_data["text"], train_data["label"])
    return model



def source_oof_text_probabilities(data):
    probabilities = np.full(len(data), np.nan, dtype=np.float32)

    for source in sorted(data["source"].unique()):
        validation_mask = data["source"].eq(source).to_numpy()
        training_mask = ~validation_mask

        train = data.loc[training_mask]
        validation = data.loc[validation_mask]

        if train["label"].nunique() != 2:
            raise ValueError(
                f"Training fold without both classes when holding out {source}"
            )

        print(
            f"    Text OOF: holding out {source} "
            f"({len(validation):,} emails)"
        )

        model = fit_text_model(train)

        probabilities[validation_mask] = positive_probabilities(
            model,
            validation["text"],
        )

        del model
        gc.collect()

    if np.isnan(probabilities).any():
        raise RuntimeError("Some rows did not receive OOF text predictions")

    return probabilities



def build_meta_model():
    return Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            C=1.0,
            class_weight="balanced",
            max_iter=1000,
            solver="liblinear",
            random_state=RANDOM_STATE,
        )),
    ])


def combine_meta_features(text_probabilities, url_features):
    text_probabilities = np.asarray(
        text_probabilities,
        dtype=np.float32,
    ).reshape(-1, 1)

    url_features = np.asarray(url_features, dtype=np.float32)

    if len(text_probabilities) != len(url_features):
        raise ValueError("Text probabilities and URL features have different lengths")

    return np.hstack([text_probabilities, url_features]).astype(np.float32)


def fit_meta_model(text_probabilities, url_features, labels):
    features = combine_meta_features(text_probabilities, url_features)

    model = build_meta_model()
    model.fit(features, labels)

    return model


def predict_fusion_probabilities(
    meta_model,
    text_probabilities,
    url_features,
):
    features = combine_meta_features(text_probabilities, url_features)
    positive_index = list(meta_model.classes_).index(1)

    return meta_model.predict_proba(features)[:, positive_index]



def nested_oof_fusion_probabilities(data, url_features):
    data = data.reset_index(drop=True)
    url_features = np.asarray(url_features, dtype=np.float32)

    if len(data) != len(url_features):
        raise ValueError("Dataset and URL feature matrix lengths differ")

    probabilities = np.full(len(data), np.nan, dtype=np.float32)
    sources = sorted(data["source"].unique())

    if len(sources) < 3:
        raise ValueError("Nested cross-fitting requires at least three sources")

    for source in sources:
        validation_positions = np.flatnonzero(
            data["source"].eq(source).to_numpy()
        )
        training_positions = np.flatnonzero(
            ~data["source"].eq(source).to_numpy()
        )

        meta_train = data.iloc[training_positions].reset_index(drop=True)
        meta_validation = data.iloc[validation_positions].reset_index(drop=True)

        if meta_train["label"].nunique() != 2:
            raise ValueError(
                f"Meta-training data lacks both classes when holding out {source}"
            )

        print(f"\n  Nested fusion OOF: holding out {source}")

        # First layer: source-aware OOF text predictions for meta-training.
        inner_text_probabilities = source_oof_text_probabilities(meta_train)

        # Fit the meta-model only on inner out-of-fold predictions.
        meta_model = fit_meta_model(
            inner_text_probabilities,
            url_features[training_positions],
            meta_train["label"].to_numpy(),
        )

        # Fit the text model on all available meta-training sources.
        text_model = fit_text_model(meta_train)

        validation_text_probabilities = positive_probabilities(
            text_model,
            meta_validation["text"],
        )

        # Predict the excluded source with the fitted fusion model.
        probabilities[validation_positions] = predict_fusion_probabilities(
            meta_model,
            validation_text_probabilities,
            url_features[validation_positions],
        )

        del meta_model, text_model
        gc.collect()

    if np.isnan(probabilities).any():
        raise RuntimeError("Some rows did not receive nested OOF predictions")

    return probabilities



def pick_thresholds(y, probabilities):
    precision, recall, thresholds = precision_recall_curve(
        y,
        probabilities,
    )

    precision_candidates = np.flatnonzero(
        precision[:-1] >= PRECISION_TARGET
    )
    recall_candidates = np.flatnonzero(
        recall[:-1] >= RECALL_TARGET
    )

    precision_met = len(precision_candidates) > 0
    recall_met = len(recall_candidates) > 0

    if not precision_met or not recall_met:
        return {
            "t_low": 0.0,
            "t_high": 1.000001,
            "precision_target_met": bool(precision_met),
            "recall_target_met": bool(recall_met),
            "fallback": True,
            "reason": "At least one threshold target was not achievable",
        }

    t_high = float(thresholds[precision_candidates[0]])
    t_low = float(thresholds[recall_candidates[-1]])

    if t_low > t_high:
        return {
            "t_low": 0.0,
            "t_high": 1.000001,
            "precision_target_met": True,
            "recall_target_met": True,
            "fallback": True,
            "reason": "The two threshold targets produced conflicting boundaries",
        }

    return {
        "t_low": t_low,
        "t_high": t_high,
        "precision_target_met": True,
        "recall_target_met": True,
        "fallback": False,
        "reason": "Both threshold targets were achieved",
    }


def assign_zones(probabilities, thresholds):
    probabilities = np.asarray(probabilities)

    if thresholds["fallback"]:
        return np.full(len(probabilities), "Review", dtype=object)

    low = thresholds["t_low"]
    high = thresholds["t_high"]

    return np.where(
        probabilities < low,
        "Deliver",
        np.where(probabilities >= high, "Quarantine", "Review"),
    )


def tpr_at_fpr(y, probabilities, target_fpr=FPR_TARGET):
    fpr, tpr, _ = roc_curve(y, probabilities)

    return float(np.interp(target_fpr, fpr, tpr))



def evaluate_binary_model(name, y_true, probabilities):
    predictions = (probabilities >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1],
    ).ravel()

    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print(f"\n  {name}")
    print(f"    Accuracy:  {accuracy_score(y_true, predictions):.4f}")
    print(f"    Precision: {precision_score(y_true, predictions, zero_division=0):.4f}")
    print(f"    Recall:    {recall_score(y_true, predictions, zero_division=0):.4f}")
    print(f"    F1:        {f1_score(y_true, predictions, zero_division=0):.4f}")
    print(f"    ROC-AUC:   {roc_auc_score(y_true, probabilities):.4f}")
    print(f"    PR-AUC:    {average_precision_score(y_true, probabilities):.4f}")
    print(f"    FPR:       {fpr:.4f}")
    print(f"    Recall at 1% FPR: {tpr_at_fpr(y_true, probabilities):.4f}")
    print(f"    Confusion matrix [[TN, FP], [FN, TP]]: [[{tn}, {fp}], [{fn}, {tp}]]")


def evaluate_mixed_holdout(
    source,
    test_data,
    text_probabilities,
    fusion_probabilities,
    thresholds,
):
    y_true = test_data["label"].to_numpy()

    print("\n" + "=" * 65)
    print(f"HELD-OUT MIXED CORPUS: {source}")
    print(f"Test emails: {len(test_data):,}")
    print("=" * 65)

    evaluate_binary_model("TEXT ONLY", y_true, text_probabilities)
    evaluate_binary_model("TEXT + URL FUSION", y_true, fusion_probabilities)

    zones = assign_zones(fusion_probabilities, thresholds)
    zone_counts = pd.Series(zones).value_counts()

    print("\n  TRAINING-DERIVED THREE-ZONE POLICY")
    print(f"    Lower threshold: {thresholds['t_low']:.6f}")
    print(f"    Upper threshold: {thresholds['t_high']:.6f}")
    print(f"    Fallback to all-review: {thresholds['fallback']}")
    print(f"    Threshold status: {thresholds['reason']}")

    for zone in ["Deliver", "Review", "Quarantine"]:
        count = int(zone_counts.get(zone, 0))
        print(f"    {zone}: {count:,} ({count / len(test_data):.1%})")

    for zone in ["Deliver", "Review", "Quarantine"]:
        mask = zones == zone
        if mask.any():
            positives = int(y_true[mask].sum())
            print(
                f"    {zone} actual positives: {positives:,}/{int(mask.sum()):,}"
            )


def evaluate_positive_holdout(
    source,
    test_data,
    text_probabilities,
    fusion_probabilities,
    thresholds,
):
    print("\n" + "=" * 65)
    print(f"HELD-OUT POSITIVE-ONLY CORPUS: {source}")
    print(f"Positive emails: {len(test_data):,}")
    print("=" * 65)

    text_detected = int((text_probabilities >= 0.5).sum())
    fusion_detected = int((fusion_probabilities >= 0.5).sum())

    print(
        f"  Text-only detection rate: "
        f"{text_detected:,}/{len(test_data):,} "
        f"({text_detected / len(test_data):.4f})"
    )
    print(
        f"  Fusion detection rate: "
        f"{fusion_detected:,}/{len(test_data):,} "
        f"({fusion_detected / len(test_data):.4f})"
    )

    zones = assign_zones(fusion_probabilities, thresholds)
    counts = pd.Series(zones).value_counts()

    print("\n  Training-derived fusion zones:")
    for zone in ["Deliver", "Review", "Quarantine"]:
        count = int(counts.get(zone, 0))
        print(f"    {zone}: {count:,} ({count / len(test_data):.1%})")

    print(
        "  FPR and full binary confusion matrix: "
        "not measurable on positive-only data."
    )




def remove_cross_corpus_duplicates(train_data, test_data):
    train_data = train_data.copy()
    test_data = test_data.copy()

    train_texts = set(
        train_data.loc[
            train_data["normalized"].ne(""),
            "normalized",
        ]
    )
    test_texts = set(
        test_data.loc[
            test_data["normalized"].ne(""),
            "normalized",
        ]
    )

    overlap = train_texts.intersection(test_texts)

    train_before = len(train_data)
    test_before = len(test_data)

    if overlap:
        train_data = train_data[
            ~train_data["normalized"].isin(overlap)
        ].copy()

        test_data = test_data[
            ~test_data["normalized"].isin(overlap)
        ].copy()

    overlap_train_removed = train_before - len(train_data)
    overlap_test_removed = test_before - len(test_data)

    before_internal_dedup = len(train_data)
    train_data = train_data.drop_duplicates(
        subset="normalized",
        keep="first",
    ).copy()

    internal_removed = before_internal_dedup - len(train_data)

    print(
        f"    Cross-corpus overlap groups removed: {len(overlap):,}"
    )
    print(
        f"    Overlap records removed: "
        f"train={overlap_train_removed:,}, "
        f"test={overlap_test_removed:,}"
    )
    print(
        f"    Additional training duplicates removed: "
        f"{internal_removed:,}"
    )

    return (
        train_data.reset_index(drop=True),
        test_data.reset_index(drop=True),
    )



def run_mixed_loco(data, domain_bundle):
    checkpoint_path = CHECKPOINT_DIR / "mixed_loco.csv"
    results = load_checkpoint(checkpoint_path)
    completed_sources = {row["source"] for row in results}

    if not completed_sources.issubset(set(MIXED_SOURCES)):
        raise ValueError("Mixed-corpus checkpoint contains unexpected sources.")

    for source in MIXED_SOURCES:
        if source in completed_sources:
            print(f"\nSkipping completed holdout: {source}")
            continue
        print("\n\n" + "#" * 70)
        print(f"STARTING LOCO EXPERIMENT: {source}")
        print("#" * 70)

        train_data = data[data["source"] != source].copy()
        test_data = data[data["source"] == source].copy()

        train_data, test_data = remove_cross_corpus_duplicates(
            train_data,
            test_data,
        )

        if train_data["label"].nunique() != 2:
            raise ValueError(
                f"Training data for {source} does not contain both classes"
            )

        if test_data["label"].nunique() != 2:
            raise ValueError(
                f"Test corpus {source} does not contain both classes"
            )

        print(f"    Training rows: {len(train_data):,}")
        print(f"    Held-out rows: {len(test_data):,}")

        train_url = build_url_feature_matrix(train_data, domain_bundle)
        test_url = build_url_feature_matrix(test_data, domain_bundle)

        print("\n    Generating nested training-side fusion predictions...")
        training_fusion_oof = nested_oof_fusion_probabilities(
            train_data,
            train_url,
        )

        thresholds = pick_thresholds(
            train_data["label"].to_numpy(),
            training_fusion_oof,
        )

        print("\n    Fitting final training-side models...")
        training_text_oof = source_oof_text_probabilities(train_data)

        meta_model = fit_meta_model(
            training_text_oof,
            train_url,
            train_data["label"].to_numpy(),
        )

        text_model = fit_text_model(train_data)

        test_text_probabilities = positive_probabilities(
            text_model,
            test_data["text"],
        )

        test_fusion_probabilities = predict_fusion_probabilities(
            meta_model,
            test_text_probabilities,
            test_url,
        )

        evaluate_mixed_holdout(
            source,
            test_data,
            test_text_probabilities,
            test_fusion_probabilities,
            thresholds,
        )

        results.append({
            "source": source,
            "test_rows": len(test_data),
            "text_roc_auc": roc_auc_score(
                test_data["label"],
                test_text_probabilities,
            ),
            "fusion_roc_auc": roc_auc_score(
                test_data["label"],
                test_fusion_probabilities,
            ),
            "text_recall_at_1pct_fpr": tpr_at_fpr(
                test_data["label"],
                test_text_probabilities,
            ),
            "fusion_recall_at_1pct_fpr": tpr_at_fpr(
                test_data["label"],
                test_fusion_probabilities,
            ),
            "threshold_fallback": thresholds["fallback"],
        })

        save_checkpoint(results, checkpoint_path)
        completed_sources.add(source)

        del text_model, meta_model
        del train_url, test_url
        del training_fusion_oof, training_text_oof
        del test_text_probabilities, test_fusion_probabilities
        gc.collect()

    print("\n\n" + "=" * 70)
    print("MIXED-CORPUS LOCO SUMMARY")
    print("=" * 70)

    results_frame = pd.DataFrame(results)
    print(results_frame.to_string(index=False))

    return results_frame



def run_positive_holdouts(data, domain_bundle):
    checkpoint_path = CHECKPOINT_DIR / "positive_holdouts.csv"
    results = load_checkpoint(checkpoint_path)
    completed_sources = {row["source"] for row in results}

    if not completed_sources.issubset(set(POSITIVE_ONLY_SOURCES)):
        raise ValueError("Positive-only checkpoint contains unexpected sources.")

    for source in POSITIVE_ONLY_SOURCES:
        if source in completed_sources:
            print(f"\nSkipping completed positive holdout: {source}")
            continue
        print("\n\n" + "#" * 70)
        print(f"STARTING POSITIVE-ONLY HOLDOUT: {source}")
        print("#" * 70)

        train_data = data[data["source"] != source].copy()
        test_data = data[data["source"] == source].copy()

        train_data, test_data = remove_cross_corpus_duplicates(
            train_data,
            test_data,
        )

        if train_data["label"].nunique() != 2:
            raise ValueError(
                f"Training data for {source} does not contain both classes"
            )

        if not test_data["label"].eq(1).all():
            raise ValueError(
                f"{source} is expected to contain positive examples only"
            )

        print(f"    Training rows: {len(train_data):,}")
        print(f"    Held-out positive rows: {len(test_data):,}")

        train_url = build_url_feature_matrix(train_data, domain_bundle)
        test_url = build_url_feature_matrix(test_data, domain_bundle)

        print("\n    Generating nested training-side fusion predictions...")
        training_fusion_oof = nested_oof_fusion_probabilities(
            train_data,
            train_url,
        )

        thresholds = pick_thresholds(
            train_data["label"].to_numpy(),
            training_fusion_oof,
        )

        print("\n    Fitting final training-side models...")
        training_text_oof = source_oof_text_probabilities(train_data)

        meta_model = fit_meta_model(
            training_text_oof,
            train_url,
            train_data["label"].to_numpy(),
        )

        text_model = fit_text_model(train_data)

        test_text_probabilities = positive_probabilities(
            text_model,
            test_data["text"],
        )

        test_fusion_probabilities = predict_fusion_probabilities(
            meta_model,
            test_text_probabilities,
            test_url,
        )

        evaluate_positive_holdout(
            source,
            test_data,
            test_text_probabilities,
            test_fusion_probabilities,
            thresholds,
        )

        results.append({
            "source": source,
            "positive_test_rows": len(test_data),
            "text_detection_rate": float(
                (test_text_probabilities >= 0.5).mean()
            ),
            "fusion_detection_rate": float(
                (test_fusion_probabilities >= 0.5).mean()
            ),
            "threshold_fallback": thresholds["fallback"],
        })

        save_checkpoint(results, checkpoint_path)
        completed_sources.add(source)

        del text_model, meta_model
        del train_url, test_url
        del training_fusion_oof, training_text_oof
        del test_text_probabilities, test_fusion_probabilities
        gc.collect()

    print("\n\n" + "=" * 70)
    print("POSITIVE-ONLY HOLDOUT SUMMARY")
    print("=" * 70)

    results_frame = pd.DataFrame(results)
    print(results_frame.to_string(index=False))

    return results_frame



def train_final_model(data, domain_bundle):
    print("\n\n" + "#" * 70)
    print("FINAL MODEL TRAINING")
    print("#" * 70)

    final_data = data.drop_duplicates(
        subset="normalized",
        keep="first",
    ).copy().reset_index(drop=True)

    print(f"Final unique training emails: {len(final_data):,}")
    print("\nFinal source counts:")
    print(final_data["source"].value_counts().to_string())

    final_url = build_url_feature_matrix(final_data, domain_bundle)

    print("\nGenerating nested OOF fusion probabilities for thresholds...")
    fusion_oof = nested_oof_fusion_probabilities(
        final_data,
        final_url,
    )

    thresholds = pick_thresholds(
        final_data["label"].to_numpy(),
        fusion_oof,
    )

    print("\nGenerating source-aware OOF text probabilities...")
    text_oof = source_oof_text_probabilities(final_data)

    print("\nTraining final fusion meta-model...")
    meta_model = fit_meta_model(
        text_oof,
        final_url,
        final_data["label"].to_numpy(),
    )

    print("\nTraining final text model on all eligible data...")
    text_model = fit_text_model(final_data)

    model_bundle = {
        "text_model": text_model,
        "meta_model": meta_model,
        "thresholds": thresholds,
        "url_feature_names": URL_FEATURE_NAMES,
        "metadata": {
            "project": "PhishGuard",
            "model_type": "Text and URL fusion",
            "text_model": "TF-IDF word n-grams with Logistic Regression",
            "meta_model": "StandardScaler with Logistic Regression",
            "training_rows": len(final_data),
            "training_sources": sorted(final_data["source"].unique().tolist()),
            "positive_kinds": ["spam", "phishing", "fraud"],
            "random_state": RANDOM_STATE,
        },
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    temporary_model_path = MODEL_PATH.with_name(
        MODEL_PATH.name + ".tmp"
    )

    try:
        joblib.dump(model_bundle, temporary_model_path)
        temporary_model_path.replace(MODEL_PATH)
    finally:
        if temporary_model_path.exists():
            temporary_model_path.unlink()

    print("\n" + "=" * 70)
    print("FINAL MODEL SAVED")
    print("=" * 70)
    print(f"Model path: {MODEL_PATH}")
    print(f"Training rows: {len(final_data):,}")
    print(f"Thresholds: {thresholds}")

    del final_url, fusion_oof, text_oof
    gc.collect()

    return model_bundle


def build_parser():
    parser = argparse.ArgumentParser(
        description="PhishGuard Day 7 text and URL fusion pipeline"
    )
    parser.add_argument(
        "--stage",
        choices=["mixed", "positive", "final", "all"],
        default="mixed",
        help="Pipeline stage to execute (default: mixed)",
    )
    return parser


def main(args=None):
    if args is None:
        args = build_parser().parse_args()

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 70)
    print("PHISHGUARD - DAY 7 TEXT + URL FUSION")
    print(f"Selected stage: {args.stage}")
    print("=" * 70)

    data = load_data()
    domain_bundle = load_domain_model()

    print("\nLoaded Day 5 registered-domain model successfully.")

    mixed_results = None
    positive_results = None
    final_bundle = None

    if args.stage in ("mixed", "all"):
        mixed_results = run_mixed_loco(data, domain_bundle)
        print(f"Mixed-corpus results: {len(mixed_results)} holdouts")

    if args.stage in ("positive", "all"):
        positive_results = run_positive_holdouts(data, domain_bundle)
        print(f"Positive-only results: {len(positive_results)} holdouts")

    if args.stage in ("final", "all"):
        final_bundle = train_final_model(data, domain_bundle)
        print(f"Final model: {MODEL_PATH}")
        print(f"Thresholds: {final_bundle['thresholds']}")

    print("\nSelected Day 7 stage completed.")
    print("Remember:")
    print("- Pooled results are not independent phishing/fraud evidence.")
    print("- Positive-only holdouts cannot measure false-positive rates.")
    print("- URL features are extracted from email bodies only.")
    print("- Three-zone thresholds are derived from training-side OOF predictions.")


if __name__ == "__main__":
    import contextlib

    class Tee:
        def __init__(self, *streams):
            self.streams = streams

        def write(self, message):
            for stream in self.streams:
                stream.write(message)
                stream.flush()

        def flush(self):
            for stream in self.streams:
                stream.flush()

    from datetime import datetime

    args = build_parser().parse_args()

    with REPORT_PATH.open("a", encoding="utf-8") as report:
        report.write("\n" + "=" * 70 + "\n")
        report.write(
            f"NEW DAY 7 RUN: {datetime.now().astimezone().isoformat()}\n"
        )
        report.write("=" * 70 + "\n")
        report.flush()

        with contextlib.redirect_stdout(Tee(sys.stdout, report)):
            main(args)





