"""
Train XGBoost Classifier for NIDS.
"""
import os
import time
import joblib
import logging
import numpy as np
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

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

    logging.info("Loading preprocessed data...")
    X_train = joblib.load(os.path.join(data_dir, "X_train.pkl"))
    X_test  = joblib.load(os.path.join(data_dir, "X_test.pkl"))
    y_train = joblib.load(os.path.join(data_dir, "y_train.pkl"))
    y_test  = joblib.load(os.path.join(data_dir, "y_test.pkl"))
    
    classes, counts = np.unique(y_train, return_counts=True)
    if len(classes) == 2:
        neg_count, pos_count = counts[0], counts[1]
        scale_pos_weight = float(neg_count / pos_count)
    else:
        scale_pos_weight = 1.0

    # tree_method='hist' enables blazing fast histogram-based training on multi-million row datasets
    model = XGBClassifier(
        n_estimators=100, 
        max_depth=7, 
        learning_rate=0.1, 
        scale_pos_weight=scale_pos_weight, 
        tree_method='hist',
        eval_metric='logloss', 
        n_jobs=-1,
        random_state=42
    )
    
    logging.info(f"Training XGBClassifier (tree_method='hist', scale_pos_weight={scale_pos_weight:.2f})...")
    start_time = time.time()
    model.fit(X_train, y_train)
    train_time = time.time() - start_time
    logging.info(f"Training completed in {train_time:.2f} seconds.")
    
    logging.info("Predicting on test data...")
    start_time = time.time()
    y_pred = model.predict(X_test)
    predict_time = time.time() - start_time
    logging.info(f"Prediction completed in {predict_time:.2f} seconds.")
    
    metrics = calculate_metrics(y_test, y_pred)
    metrics['Training Time'] = train_time
    metrics['Prediction Time'] = predict_time
    
    logging.info("\n" + "=" * 55)
    logging.info("                 XGBOOST EVALUATION")
    logging.info("=" * 55)
    for k, v in metrics.items():
        if k == 'Confusion Matrix':
            logging.info(f"{k}:\n{v}")
        elif isinstance(v, float):
            logging.info(f"{k:20s}: {v:.6f}")
        else:
            logging.info(f"{k:20s}: {v}")
    logging.info("=" * 55 + "\n")
    
    model_path = os.path.join(models_dir, "xgboost.pkl")
    joblib.dump(model, model_path)
    logging.info(f"Model saved to {model_path}")
    
    metrics_path = os.path.join(metrics_dir, "xgboost_metrics.pkl")
    joblib.dump(metrics, metrics_path)
    logging.info(f"Metrics saved to {metrics_path}")

if __name__ == "__main__":
    main()
