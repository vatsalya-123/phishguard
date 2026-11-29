import glob
import os
import pandas as pd

for path in sorted(glob.glob("data/raw/emails/*.csv")):
    df = pd.read_csv(path, encoding="latin-1", on_bad_lines="skip")

    print("\n" + "=" * 60)
    print(os.path.basename(path), df.shape)
    print("Columns:", list(df.columns))

    lab = next((c for c in df.columns if c.lower() == "label"), None)

    if lab:
        print(df[lab].value_counts(dropna=False))

    row = df.iloc[0]

    for c in df.columns:
        print(f"  {c}: {str(row[c])[:120]!r}")
