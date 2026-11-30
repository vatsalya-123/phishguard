import glob
import os
import pandas as pd

for path in sorted(glob.glob("data/raw/emails/*.csv")):
    name = os.path.basename(path)

    if name.lower() == "phishing_email.csv":
        continue

    df = pd.read_csv(path, encoding="latin-1", on_bad_lines="skip")

    label_col = next(c for c in df.columns if c.lower() == "label")

    print("\n" + "=" * 75)
    print("DATASET:", name)

    if "urls" in df.columns:
        print("URL field values:")
        print(df["urls"].value_counts(dropna=False).head(10))

    for label_value in df[label_col].dropna().unique():
        group = df[df[label_col] == label_value]
        samples = group.sample(n=min(2, len(group)), random_state=0)

        print(f"\n--- LABEL {label_value} ({len(group)} emails) ---")

        for _, row in samples.iterrows():
            subject = str(row.get("subject", ""))
            body = str(row.get("body", ""))

            print("Subject:", subject[:200])
            print("Body:", body[:450].replace("\n", " "))
            print("-" * 50)
