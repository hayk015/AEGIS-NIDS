"""
Train Random Forest Classifier for NIDS.
"""
import os
import time
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix)

def calculate_metrics(y_true, y_pred):
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    return {
        "Accuracy":        accuracy_score(y_true, y_pred),
        "Precision":       precision_score(y_true, y_pred, zero_division=0),
        "Recall":          recall_score(y_true, y_pred, zero_division=0),
        "F1-score":        f1_score(y_true, y_pred, zero_division=0),
        "Confusion Matrix": cm,
        "FPR":             float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
        "FNR":             float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0,
    }

def main():
    cur = os.path.dirname(os.path.abspath(__file__))
    while cur and cur != os.path.dirname(cur):
        if os.path.exists(os.path.join(cur, "models")) or os.path.exists(os.path.join(cur, "requirements.txt")):
            break
        cur = os.path.dirname(cur)
    base_dir    = cur
    data_dir    = os.path.join(base_dir, "dataset", "processed")
    if not os.path.exists(data_dir):
        data_dir = os.path.join(base_dir, "Dataset", "processed")
    if not os.path.exists(data_dir):
        data_dir = os.path.join(base_dir, "data", "processed")
    models_dir  = os.path.join(base_dir, "models")
    metrics_dir = os.path.join(base_dir, "results", "metrics")
    os.makedirs(models_dir, exist_ok=True)
    os.makedirs(metrics_dir, exist_ok=True)

    print("\n[RF] Loading preprocessed data...")
    X_train = joblib.load(os.path.join(data_dir, "X_train.pkl"))
    X_test  = joblib.load(os.path.join(data_dir, "X_test.pkl"))
    y_train = joblib.load(os.path.join(data_dir, "y_train.pkl"))
    y_test  = joblib.load(os.path.join(data_dir, "y_test.pkl"))
    print(f"  Train: {X_train.shape}   Test: {X_test.shape}")

    # Use max_samples=150_000 for fast, high-variance bagging across 100 trees
    max_samples = min(150_000, len(X_train))
    model = RandomForestClassifier(
        n_estimators=100, 
        max_depth=18, 
        max_samples=max_samples,
        n_jobs=-1,
        class_weight="balanced", 
        random_state=42
    )

    print(f"[RF] Training RandomForestClassifier (100 estimators, max_samples={max_samples:,})...")
    t0 = time.time()
    model.fit(X_train, y_train)
    train_time = time.time() - t0
    print(f"  Training time: {train_time:.2f}s")

    print("[RF] Predicting on test dataset...")
    t0 = time.time()
    y_pred = model.predict(X_test)
    predict_time = time.time() - t0
    print(f"  Prediction time: {predict_time:.4f}s")

    metrics = calculate_metrics(y_test, y_pred)
    metrics["Training Time"]    = train_time
    metrics["Prediction Time"]  = predict_time

    print("\n" + "=" * 55)
    print("              RANDOM FOREST EVALUATION")
    print("=" * 55)
    for k, v in metrics.items():
        if k == "Confusion Matrix":
            print(f"  {k}:\n{v}")
        elif isinstance(v, float):
            print(f"  {k:20s}: {v:.6f}")
        else:
            print(f"  {k:20s}: {v}")
    print("=" * 55 + "\n")

    joblib.dump(model,   os.path.join(models_dir,  "random_forest.pkl"))
    joblib.dump(metrics, os.path.join(metrics_dir, "random_forest_metrics.pkl"))
    print(f"  [+] Saved model  -> {models_dir}/random_forest.pkl")
    print(f"  [+] Saved metrics -> {metrics_dir}/random_forest_metrics.pkl\n")

if __name__ == "__main__":
    main()
