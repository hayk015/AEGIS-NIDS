"""
Layer 3 Unsupervised Anomaly Detector for AEGIS-NIDS (v2).
Combines Isolation Forest and Gaussian Mixture Model (EM algorithm) on benign baseline
samples to detect potential zero-day anomalies missed by supervised models.
"""
import logging
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.mixture import GaussianMixture

logger = logging.getLogger(__name__)


class UnsupervisedAnomalyDetector:
    """IsolationForest + GMM (EM) zero-day anomaly scoring layer."""

    def __init__(self, feature_columns=None, contamination=0.02):
        self.feature_columns = feature_columns or []
        self.contamination = contamination
        self.iso_forest = None
        self.gmm = None
        self.gmm_threshold = None
        self.fitted = False

    def fit(self, X_benign: np.ndarray, max_samples: int = 8000):
        """Fits IsolationForest and GMM (EM) on benign scaled feature vectors."""
        if X_benign is None or len(X_benign) < 50:
            logger.warning("Insufficient benign samples to fit UnsupervisedAnomalyDetector.")
            return False

        if len(X_benign) > max_samples:
            rng = np.random.default_rng(42)
            idx = rng.choice(len(X_benign), size=max_samples, replace=False)
            X_fit = X_benign[idx]
        else:
            X_fit = X_benign

        self.iso_forest = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            n_jobs=-1,
            random_state=42,
        )
        self.iso_forest.fit(X_fit)

        self.gmm = GaussianMixture(
            n_components=3,
            covariance_type="diag",
            reg_covar=1e-4,
            max_iter=100,
            random_state=42,
        )
        self.gmm.fit(X_fit)
        log_probs = self.gmm.score_samples(X_fit)
        self.gmm_threshold = float(np.percentile(log_probs, 2.0))
        self.fitted = True
        logger.info(f"UnsupervisedAnomalyDetector fitted on {len(X_fit)} benign flows (GMM threshold={self.gmm_threshold:.2f}).")
        return True

    def score(self, feature_vector: np.ndarray) -> dict:
        """Returns normalized anomaly score [0, 1] and is_anomaly flag."""
        if not self.fitted:
            return {"fitted": False, "anomaly_score": 0.0, "is_anomaly": False}

        vec = np.asarray(feature_vector, dtype=np.float32)
        if vec.ndim == 1:
            vec = vec.reshape(1, -1)

        iso_pred = int(self.iso_forest.predict(vec)[0])  # -1 = anomaly, 1 = normal
        iso_raw = float(-self.iso_forest.decision_function(vec)[0])
        iso_norm = float(np.clip(0.5 + iso_raw * 1.5, 0.0, 1.0))

        gmm_ll = float(self.gmm.score_samples(vec)[0])
        gmm_anom = gmm_ll < self.gmm_threshold
        gmm_norm = float(np.clip((self.gmm_threshold - gmm_ll) / (abs(self.gmm_threshold) + 1e-5) + 0.5, 0.0, 1.0)) if gmm_anom else 0.1

        combined = round(float(0.6 * iso_norm + 0.4 * gmm_norm), 4)
        is_anom = (iso_pred == -1 and gmm_anom) or combined >= 0.72
        return {
            "fitted": True,
            "anomaly_score": combined,
            "is_anomaly": bool(is_anom),
            "iso_outlier": (iso_pred == -1),
            "gmm_outlier": bool(gmm_anom),
        }
