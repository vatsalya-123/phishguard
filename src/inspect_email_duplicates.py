from pathlib import Path
import hashlib
import pandas as pd

files = ["Enron.csv", "SpamAssasin.csv"]
records = []

for filename in files:
    df = pd.read_csv(
        Path("data/raw/emails") / filename,
        encoding="latin-1",
        on_bad_lines="skip",
        low_memory=False,
    )

    subject = df["subject"].fillna("").astype(str)
    body = df["body"].fillna("").astype(str)

    normalized = (subject + " " + body).str.lower().str.split().str.join(" ")

    for index, value in normalized.items():
        if not value:
            continue

        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()

        records.append({
            "source": filename,
            "row": index,
            "label": df.loc[index, "label"],
            "hash": digest,
            "subject": subject.loc[index][:120],
            "body": body.loc[index][:180].replace("\n", " "),
        })

result = pd.DataFrame(records)

cross_hashes = (
    result.groupby("hash")["source"]
    .nunique()
)

cross_hashes = cross_hashes[cross_hashes > 1].index

duplicates = result[result["hash"].isin(cross_hashes)]

print("CROSS-CORPUS DUPLICATE RECORDS")
print(duplicates.drop(columns=["hash"]).to_string(index=False))
