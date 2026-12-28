"""
train_detector.py - lightweight side-channel Trojan detector + honest evaluation.

Input : traces.csv from collect_xadc.py (designs clean / active / dormant,
        several sessions each).
Task  : binary clean-vs-Trojan on XADC features, light enough to run on the
        Cortex-A9 (logistic regression; random forest shown for comparison).

Rigor built in - this is what makes the result believable, not just high:
  * GroupKFold by SESSION: the model is always tested on sessions it never
    trained on, so it cannot cheat on a per-session warm-up curve.
  * label-swap control: retrain on shuffled labels; AUC must collapse to ~0.5.
    If it doesn't, your "detection" was fitting session artifacts, not the Trojan.
  * per-design detection rate: reports active vs dormant separately, so the
    (expected) result "active is easy, dormant may be below the noise floor"
    is measured, not assumed.

    python3 train_detector.py traces.csv
"""
import sys, numpy as np, pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score, confusion_matrix

META = {"design", "session", "workload"}

def load(path):
    df = pd.read_csv(path)
    feats = [c for c in df.columns if c not in META]
    df[feats] = df[feats].apply(pd.to_numeric, errors="coerce")
    df = df.dropna(axis=1, how="all").dropna()
    feats = [c for c in df.columns if c not in META]
    df["y"] = (df["design"] != "clean").astype(int)      # 1 = Trojaned
    return df, feats

def cv_auc(model, X, y, groups):
    """Grouped CV; return out-of-fold scores for AUC + per-sample predictions."""
    oof = np.zeros(len(y), float)
    n = min(5, len(np.unique(groups)))
    if n < 2:
        raise SystemExit("Need >=2 sessions to evaluate without leakage. "
                         "Collect more sessions (--session) per design.")
    gkf = GroupKFold(n_splits=n)
    for tr, te in gkf.split(X, y, groups):
        m = model()
        m.fit(X[tr], y[tr])
        oof[te] = m.predict_proba(X[te])[:, 1]
    return oof

def report(name, y, score, design, thr=0.5):
    auc = roc_auc_score(y, score)
    pred = (score >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    tpr = tp / (tp + fn) if (tp + fn) else float("nan")
    fpr = fp / (fp + tn) if (fp + tn) else float("nan")
    print("\n== %s ==" % name)
    print("  ROC-AUC        : %.3f" % auc)
    print("  TPR (recall)   : %.3f     FPR (false alarm): %.3f" % (tpr, fpr))
    # per-design detection rate (among Trojaned samples)
    for d in sorted(set(design)):
        if d == "clean": continue
        m = (design == d)
        det = pred[m].mean() if m.any() else float("nan")
        print("  detect[%-7s]: %.3f  (n=%d)" % (d, det, m.sum()))
    return auc

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "traces.csv"
    df, feats = load(path)
    X = df[feats].to_numpy(float)
    y = df["y"].to_numpy(int)
    groups = df["session"].to_numpy()
    design = df["design"].to_numpy()
    print("samples=%d  features=%d  sessions=%d  (clean=%d trojan=%d)"
          % (len(df), len(feats), len(set(groups)), (y == 0).sum(), (y == 1).sum()))

    logit = lambda: make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000))
    forest = lambda: RandomForestClassifier(n_estimators=200, random_state=0)

    auc_l = report("Logistic regression (session-split)", y, cv_auc(logit, X, y, groups), design)
    report("Random forest (session-split)", y, cv_auc(forest, X, y, groups), design)

    # ---- label-swap control: AUC must collapse to chance ----
    rng = np.random.RandomState(0)
    yshuf = rng.permutation(y)
    auc_ctrl = roc_auc_score(yshuf, cv_auc(logit, X, yshuf, groups))
    print("\n== CONTROL: shuffled labels ==")
    print("  ROC-AUC        : %.3f   (must be ~0.5; real AUC was %.3f)" % (auc_ctrl, auc_l))
    if auc_ctrl > 0.65:
        print("  WARNING: control AUC high -> model is fitting session artifacts, "
              "not the Trojan. Collect more balanced sessions before trusting results.")

    # ---- fit final model on everything, save ----
    final = logit(); final.fit(X, y)
    try:
        import joblib; joblib.dump({"model": final, "feats": feats}, "detector.joblib")
        print("\nsaved final model -> detector.joblib")
    except Exception as e:
        print("could not save model:", e)

if __name__ == "__main__":
    main()
