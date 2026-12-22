"""Train the person-name model: character n-gram logistic regression, exported to JSON (no pickle, no sklearn at runtime).

    python scripts/train_names.py
"""

import json
import sys
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from data.names_train import FIRST, LAST, OTHER  # noqa: E402
from dpdpscan.names import grams  # noqa: E402


def main() -> None:
    names = sorted(set(FIRST) | set(LAST))
    other = sorted(set(OTHER) - set(names))
    words = names + other
    y = np.array([1] * len(names) + [0] * len(other))
    vec = CountVectorizer(analyzer=grams, binary=True, min_df=2)
    clf = LogisticRegression(C=1.5, max_iter=2000, class_weight="balanced").fit(vec.fit_transform(words), y)
    weights = {g: round(float(w), 3) for g, w in zip(vec.get_feature_names_out(), clf.coef_[0]) if abs(w) > 0.02}
    out = ROOT / "dpdpscan" / "names_model.json"
    out.write_text(json.dumps({"bias": round(float(clf.intercept_[0]), 4), "names": names, "other": other,
                               "weights": weights}, separators=(",", ":")))
    print(f"{len(names)} names, {len(other)} other words, {len(weights)} weights -> {out.name}")


if __name__ == "__main__":
    main()
