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

    for value in normalized:
        if not value:
            continue

        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        records.append({"source": filename, "hash": digest})

audit = pd.DataFrame(records)

grouped = audit.groupby("hash").agg(
    occurrences=("source", "size"),
    corpus_count=("source", "nunique"),
)

within = audit.groupby(["source", "hash"]).size()
within_extra = int((within - 1).clip(lower=0).sum())

cross = grouped[grouped["corpus_count"] > 1]
all_duplicates = grouped[grouped["occurrences"] > 1]

print("TOTAL NON-EMPTY EMAILS:", len(audit))
print("UNIQUE NORMALIZED EMAILS:", audit["hash"].nunique())
print("ALL DUPLICATE GROUPS:", len(all_duplicates))
print("WITHIN-CORPUS EXTRA OCCURRENCES:", within_extra)
print("CROSS-CORPUS DUPLICATE GROUPS:", len(cross))
print("RECORDS IN CROSS-CORPUS GROUPS:", int(cross["occurrences"].sum()))
print("CROSS-CORPUS EXTRA OCCURRENCES:", int((cross["occurrences"] - 1).sum()))

print("\nWITHIN-CORPUS EXTRA DUPLICATES BY SOURCE:")
print(
    within.reset_index(name="count")
    .assign(extra=lambda x: (x["count"] - 1).clip(lower=0))
    .groupby("source")["extra"]
    .sum()
    .to_string()
)
