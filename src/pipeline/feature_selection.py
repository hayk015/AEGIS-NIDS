"""
Feature Selection using tree-based feature importance.
"""
import numpy as np
from sklearn.ensemble import RandomForestClassifier


def select_features(X, y, feature_names, k=30):
    """
    Select top-K features using Random Forest feature importance.

    Parameters
    ----------
    X : array-like, shape (n_samples, n_features)
    y : array-like, shape (n_samples,)
    feature_names : list of str
    k : int, number of top features to keep

    Returns
    -------
    selected : list of str – selected feature names
    importances : dict – feature_name -> importance score
    """
    print(f"  Running feature selection (RF, k={k})...")
    rf = RandomForestClassifier(
        n_estimators=50, max_depth=10, n_jobs=-1, random_state=42
    )
    # Use a sample for speed
    n = min(100_000, len(X))
    idx = np.random.RandomState(42).choice(len(X), n, replace=False)
    rf.fit(X[idx], y[idx])

    imp = rf.feature_importances_
    pairs = sorted(zip(feature_names, imp), key=lambda x: x[1], reverse=True)

    selected = [name for name, _ in pairs[:k]]
    importances = {name: float(score) for name, score in pairs}

    print(f"  Top-{k} features: {selected}")
    return selected, importances
