import pandas as pd

for name in ["CEAS_08.csv", "Enron.csv"]:
    path = "data/raw/emails/" + name
    df = pd.read_csv(path, encoding="latin-1", on_bad_lines="skip")

    print("\n" + "=" * 70)
    print("DATASET:", name)

    for label in [0, 1]:
        group = df[df["label"] == label]
        samples = group.sample(n=min(10, len(group)), random_state=42)

        print(f"\nLABEL {label} — {len(group)} records")

        for _, row in samples.iterrows():
            print("SUBJECT:", str(row.get("subject", ""))[:150])
            print("BODY:", str(row.get("body", ""))[:250].replace("\n", " "))
            print("-" * 40)
