from pathlib import Path
import sys
import time
import gc

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fusion_email import load_data, fit_text_model, positive_probabilities

SAMPLE_SIZE = 5000
RANDOM_STATE = 42


def main():
    print("PHISHGUARD SIX-CORPUS TEXT MODEL BENCHMARK")
    print("=" * 50)

    data = load_data()

    groups = []

    for _, group in data.groupby(["source", "label"]):
        n = min(
            len(group),
            max(1, round(SAMPLE_SIZE * len(group) / len(data)))
        )
        groups.append(group.sample(n=n, random_state=RANDOM_STATE))

    sample = pd.concat(groups, ignore_index=True)

    print(f"\nSample rows: {len(sample):,}")
    print("\nRows by source and label:")
    print(sample.groupby(["source", "label"]).size().to_string())

    print("\nStarting one text-model fit...")
    start = time.perf_counter()

    model = fit_text_model(sample)

    elapsed = time.perf_counter() - start

    print(f"\nFit time: {elapsed:.2f} seconds")

    probabilities = positive_probabilities(model, sample["text"])

    print(f"Prediction check: {len(probabilities):,} probabilities")
    print(
        f"Probability range: "
        f"{probabilities.min():.4f} to {probabilities.max():.4f}"
    )

    del model, probabilities, sample, data, groups
    gc.collect()

    print("\nBenchmark completed. No production model was changed.")


if __name__ == "__main__":
    main()
