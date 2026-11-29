from pathlib import Path
import hashlib
import pandas as pd

files = [
    "CEAS_08.csv",
    "Enron.csv",
    "Ling.csv",
    "Nazario.csv",
    "Nigerian_Fraud.csv",
    "SpamAssasin.csv",
]

records = []

for filename in files:
    df = pd.read_csv(
        Path("data/raw/emails") / filename,
        encoding="latin-1",
        on_bad_lines="skip",
        low_memory=False,
    )

    subject = df["subject"].fillna("").astype(str) if "subject" in df else pd.Series("", index=df.index)
    body = df["body"].fillna("").astype(str) if "body" in df else pd.Series("", index=df.index)

    normalized = (subject + " " + body).str.lower().str.split().str.join(" ")

    for index, value in normalized.items():
        if not value:
            continue

        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()

        records.append({
            "source": filename,
            "hash": digest,
            "label": int(df.loc[index, "label"]),
        })

audit = pd.DataFrame(records)

conflicts = (
    audit.groupby(["source", "hash"])["label"]
    .nunique()
)

conflicts = conflicts[conflicts > 1]

print("IDENTICAL EMAILS WITH CONFLICTING LABELS:", len(conflicts))

if len(conflicts):
    print("\nConflicting groups:")
    for (source, digest), _ in conflicts.items():
        rows = audit[
            (audit["source"] == source)
            & (audit["hash"] == digest)
        ]
        print(source, rows["label"].value_counts().to_dict())
else:
    print("No conflicting labels found within individual corpora.")
