"""Train the L1 model INSIDE the lab container (so the scikit-learn version of the
model matches the one that loads it).

    python3 -m agents.l1.train --data /data/merged.csv

Same recipe as train_l1.py on Windows: 22 features, log(1+x), 80/20 split
(random_state 42, stratified on source + Label), calibrated Random Forest
(100 trees, depth 20, class_weight balanced, isotonic calibration, 3 folds).
Saves agents/l1/model/l1_model.joblib.
"""
import argparse
import os
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import brier_score_loss, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

from agents.l1 import config

SEED = 42


def main():
    parser = argparse.ArgumentParser(description="Train the L1 Random Forest")
    parser.add_argument("--data", default="/data/merged.csv")
    parser.add_argument("--out", default=config.MODEL_PATH)
    args = parser.parse_args()

    cols = config.FEATURES + ["Label", "is_attack", "source"]
    print("reading %s ..." % args.data)
    df = pd.read_csv(args.data, usecols=lambda c: c in cols, low_memory=False)
    X = np.log1p(df[config.FEATURES].clip(lower=0))
    y = df["is_attack"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=SEED,
                                          stratify=df["source"] + "_" + df["Label"])
    print("train %d rows, test %d rows, scikit-learn %s" % (len(Xtr), len(Xte), sklearn.__version__))

    t0 = time.time()
    model = CalibratedClassifierCV(
        RandomForestClassifier(n_estimators=100, max_depth=20, n_jobs=-1,
                               class_weight="balanced", random_state=SEED),
        method="isotonic", cv=3)
    model.fit(Xtr, ytr)
    p = model.predict_proba(Xte)[:, 1]
    pred = (p >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(yte, pred, labels=[0, 1]).ravel()
    print("trained in %.0f s" % (time.time() - t0))
    print("F1 %.4f  missed attacks %d  false alarms %d (%.3f%%)  Brier %.4f"
          % (f1_score(yte, pred), fn, fp, 100 * fp / (fp + tn), brier_score_loss(yte, p)))

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    joblib.dump({"model": model, "features": config.FEATURES, "transform": "log1p",
                 "sklearn_version": sklearn.__version__}, args.out)
    print("saved -> %s" % args.out)


if __name__ == "__main__":
    main()
