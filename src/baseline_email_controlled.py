from pathlib import Path
import warnings

import numpy as np
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

warnings.filterwarnings("ignore")

RAW_DIR = Path("data/raw/emails")
OUT_DIR = Path("reports/day6_email")
OUT_DIR.mkdir(parents=True, exist_ok=True)

CORPORA = {
    "CEAS_08.csv": ("CEAS_08", "spam"),
    "Enron.csv": ("Enron", "spam"),
    "Ling.csv": ("Ling", "spam"),
    "Nazario.csv": ("Nazario", "phishing"),
    "Nigerian_Fraud.csv": ("Nigerian_Fraud", "fraud"),
    "SpamAssasin.csv": ("SpamAssasin", "spam"),
}


def normalize_text(text):
    return " ".join(str(text).lower().split())


def load_data():
    frames = []

    for filename, (source, positive_kind) in CORPORA.items():
        df = pd.read_csv(
            RAW_DIR / filename,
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

        labels = pd.to_numeric(df["label"], errors="coerce")
        valid = labels.isin([0, 1])

        result = pd.DataFrame({
            "text": (subject + " " + body).str.strip(),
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

        # Remove duplicate messages within this corpus.
        before = len(result)
        result = result.drop_duplicates(
            subset=["normalized"],
            keep="first",
        ).copy()

        print(
            f"{source}: {before:,} -> {len(result):,} "
            f"after within-corpus deduplication"
        )

        frames.append(result)

    data = pd.concat(frames, ignore_index=True)

    print("\nTotal after within-corpus deduplication:", len(data))

    return data


def build_model():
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
            random_state=42,
        )),
    ])


def evaluate(name, train_df, test_df):
    if train_df["label"].nunique() < 2:
        raise ValueError(f"{name}: training data has only one class")

    if test_df["label"].nunique() < 2:
        raise ValueError(f"{name}: test data has only one class")

    print(f"\n{'=' * 65}")
    print(name)
    print("Training:", len(train_df))
    print("Testing:", len(test_df))

    model = build_model()
    model.fit(train_df["text"], train_df["label"])

    predictions = model.predict(test_df["text"])
    probabilities = model.predict_proba(test_df["text"])[:, 1]
    y_true = test_df["label"].to_numpy()

    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    ).ravel()

    metrics = {
        "evaluation": name,
        "train_size": len(train_df),
        "test_size": len(test_df),
        "accuracy": accuracy_score(y_true, predictions),
        "precision": precision_score(y_true, predictions, zero_division=0),
        "recall": recall_score(y_true, predictions, zero_division=0),
        "f1": f1_score(y_true, predictions, zero_division=0),
        "roc_auc": roc_auc_score(y_true, probabilities),
        "pr_auc": average_precision_score(y_true, probabilities),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }

    print("\nClassification report:")
    print(classification_report(
        y_true,
        predictions,
        target_names=["legitimate", "malicious_or_unwanted"],
        zero_division=0,
    ))

    print("\nConfusion matrix:")
    print(np.array([[tn, fp], [fn, tp]]))

    kind_rows = []
    predicted_df = test_df.copy()
    predicted_df["prediction"] = predictions

    print("\nPer-kind positive recall:")

    for kind in sorted(predicted_df["kind"].unique()):
        subset = predicted_df[
            (predicted_df["kind"] == kind)
            & (predicted_df["label"] == 1)
        ]

        if len(subset) == 0:
            continue

        true_positives = int((subset["prediction"] == 1).sum())
        kind_recall = true_positives / len(subset)

        print(f"{kind}: {kind_recall:.4f} ({true_positives}/{len(subset)})")

        kind_rows.append({
            "evaluation": name,
            "kind": kind,
            "positive_count": len(subset),
            "true_positives": true_positives,
            "recall": kind_recall,
        })

    return metrics, kind_rows


def remove_cross_corpus_duplicates(train_df, test_df):
    # Any normalized message shared between the two sets
    # is excluded from both sides of this evaluation.
    shared = set(train_df["normalized"]) & set(test_df["normalized"])

    train_clean = train_df[
        ~train_df["normalized"].isin(shared)
    ].copy()

    test_clean = test_df[
        ~test_df["normalized"].isin(shared)
    ].copy()

    return train_clean, test_clean, len(shared)


def main():
    data = load_data()

    metrics_rows = []
    kind_rows = []

    # Pooled split: globally deduplicate first.
    pooled = data.drop_duplicates(
        subset=["normalized"],
        keep="first",
    ).copy()

    print("\nPooled globally unique emails:", len(pooled))

    train_df, test_df = train_test_split(
        pooled,
        test_size=0.20,
        random_state=42,
        stratify=pooled["label"],
    )

    metrics, kinds = evaluate(
        "controlled_pooled_random_split",
        train_df,
        test_df,
    )

    metrics_rows.append(metrics)
    kind_rows.extend(kinds)

    # LOCO: deduplicate within each corpus already done.
    # Then exclude cross-corpus shared messages from both sides.
    mixed_sources = [
        "CEAS_08",
        "Enron",
        "Ling",
        "SpamAssasin",
    ]

    for held_out in mixed_sources:
        train_df = data[data["source"] != held_out].copy()
        test_df = data[data["source"] == held_out].copy()

        train_clean, test_clean, shared_count = (
            remove_cross_corpus_duplicates(train_df, test_df)
        )

        print(
            f"\nCross-corpus shared messages excluded for "
            f"{held_out}: {shared_count}"
        )

        metrics, kinds = evaluate(
            f"controlled_LOCO_{held_out}",
            train_clean,
            test_clean,
        )

        metrics_rows.append(metrics)
        kind_rows.extend(kinds)

    metrics_df = pd.DataFrame(metrics_rows)
    kinds_df = pd.DataFrame(kind_rows)

    metrics_df.to_csv(
        OUT_DIR / "controlled_baseline_metrics.csv",
        index=False,
    )

    kinds_df.to_csv(
        OUT_DIR / "controlled_per_kind_recall.csv",
        index=False,
    )

    print("\n\nCONTROLLED EXPERIMENT SUMMARY")
    print(metrics_df.to_string(index=False))

    print("\nSaved controlled metrics and per-kind recall.")


if __name__ == "__main__":
    main()
