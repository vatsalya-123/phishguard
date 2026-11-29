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

# Positive-category descriptions are source-level interpretations.
# Enron's positive class is treated provisionally as spam/unwanted.
CORPORA = {
    "CEAS_08.csv": ("CEAS_08", "spam"),
    "Enron.csv": ("Enron", "spam"),
    "Ling.csv": ("Ling", "spam"),
    "Nazario.csv": ("Nazario", "phishing"),
    "Nigerian_Fraud.csv": ("Nigerian_Fraud", "fraud"),
    "SpamAssasin.csv": ("SpamAssasin", "spam"),
}

def load_corpus(filename, source, positive_kind):
    path = RAW_DIR / filename

    df = pd.read_csv(
        path,
        encoding="latin-1",
        on_bad_lines="skip",
        low_memory=False,
    )

    if "label" not in df.columns:
        raise ValueError(f"{filename}: missing label column")

    if "subject" in df.columns:
        subject = df["subject"].fillna("").astype(str)
    else:
        subject = pd.Series("", index=df.index)

    if "body" in df.columns:
        body = df["body"].fillna("").astype(str)
    else:
        body = pd.Series("", index=df.index)

    if "text_combined" in df.columns:
        raise ValueError(
            f"{filename}: unexpected consolidated file; "
            "do not include it in this baseline"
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

    print(
        f"{source}: {len(result):,} usable emails | "
        f"legitimate={(result['label'] == 0).sum():,} | "
        f"positive={(result['label'] == 1).sum():,}"
    )

    return result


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
    print(f"Training emails: {len(train_df):,}")
    print(f"Testing emails:  {len(test_df):,}")
    print("Training labels:", train_df["label"].value_counts().to_dict())
    print("Testing labels: ", test_df["label"].value_counts().to_dict())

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
        "precision": precision_score(
            y_true, predictions, zero_division=0
        ),
        "recall": recall_score(
            y_true, predictions, zero_division=0
        ),
        "f1": f1_score(
            y_true, predictions, zero_division=0
        ),
        "accuracy": accuracy_score(y_true, predictions),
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

    print("Confusion matrix:")
    print(np.array([[tn, fp], [fn, tp]]))

    print("\nPer-kind positive recall:")
    kind_rows = []

    test_with_predictions = test_df.copy()
    test_with_predictions["prediction"] = predictions

    for kind in sorted(test_with_predictions["kind"].unique()):
        subset = test_with_predictions[
            (test_with_predictions["kind"] == kind)
            & (test_with_predictions["label"] == 1)
        ]

        if len(subset) == 0:
            continue

        kind_recall = (
            subset["prediction"].eq(1).sum() / len(subset)
        )

        print(
            f"{kind}: {kind_recall:.4f} "
            f"({subset['prediction'].eq(1).sum()}/{len(subset)})"
        )

        kind_rows.append({
            "evaluation": name,
            "kind": kind,
            "positive_count": len(subset),
            "true_positives": int(subset["prediction"].eq(1).sum()),
            "recall": kind_recall,
        })

    return metrics, kind_rows


def main():
    print("Loading the six original email corpora...")

    frames = []

    for filename, (source, positive_kind) in CORPORA.items():
        frames.append(
            load_corpus(filename, source, positive_kind)
        )

    data = pd.concat(frames, ignore_index=True)

    print(f"\nTotal usable emails: {len(data):,}")
    print("\nSource distribution:")
    print(pd.crosstab(data["source"], data["label"]))

    print("\nPositive-kind distribution:")
    print(data[data["label"] == 1]["kind"].value_counts())

    metrics_rows = []
    kind_rows = []

    # Experiment 1: pooled random split.
    print("\n\nEXPERIMENT 1: POOLED RANDOM SPLIT")

    train_df, test_df = train_test_split(
        data,
        test_size=0.20,
        random_state=42,
        stratify=data["label"],
    )

    metrics, kinds = evaluate(
        "pooled_random_split",
        train_df,
        test_df,
    )

    metrics_rows.append(metrics)
    kind_rows.extend(kinds)

    # Experiment 2: leave one mixed-class corpus out.
    mixed_sources = [
        "CEAS_08",
        "Enron",
        "Ling",
        "SpamAssasin",
    ]

    print("\n\nEXPERIMENT 2: LEAVE-ONE-CORPUS-OUT")

    for held_out in mixed_sources:
        train_df = data[data["source"] != held_out].copy()
        test_df = data[data["source"] == held_out].copy()

        metrics, kinds = evaluate(
            f"LOCO_{held_out}",
            train_df,
            test_df,
        )

        metrics_rows.append(metrics)
        kind_rows.extend(kinds)

    # Save all experiment results.
    metrics_df = pd.DataFrame(metrics_rows)
    kinds_df = pd.DataFrame(kind_rows)

    metrics_path = OUT_DIR / "baseline_metrics.csv"
    kinds_path = OUT_DIR / "per_kind_recall.csv"

    metrics_df.to_csv(metrics_path, index=False)
    kinds_df.to_csv(kinds_path, index=False)

    print("\n\nALL EXPERIMENTS COMPLETED")
    print("\nSummary:")
    print(metrics_df.to_string(index=False))

    print(f"\nSaved metrics: {metrics_path}")
    print(f"Saved per-kind recall: {kinds_path}")


if __name__ == "__main__":
    main()
