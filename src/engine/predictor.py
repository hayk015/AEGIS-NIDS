import os
import joblib
import time
import logging
import numpy as np

logger = logging.getLogger(__name__)

class Predictor:
    """Loads trained model, scaler, feature columns and makes real-time predictions."""
    def __init__(self, models_dir=None, model_name=None):
        if models_dir is None:
            cur = os.path.dirname(os.path.abspath(__file__))
            while cur and cur != os.path.dirname(cur):
                if os.path.exists(os.path.join(cur, "models", "scaler.pkl")) or os.path.exists(os.path.join(cur, "requirements.txt")):
                    break
                cur = os.path.dirname(cur)
            self.models_dir = os.path.join(cur, "models")
        else:
            self.models_dir = models_dir
            
        self.model = None
        self.scaler = None
        self.feature_columns = None
        self._load_components(model_name)

    def _load_components(self, model_name):
        try:
            if not model_name:
                best_model_path = os.path.join(self.models_dir, "best_model.txt")
                if os.path.exists(best_model_path):
                    with open(best_model_path, "r") as f:
                        model_name = f.read().strip()
                else:
                    # Fallback check for any available model
                    for candidate in ["xgboost.pkl", "random_forest.pkl", "extra_trees.pkl"]:
                        if os.path.exists(os.path.join(self.models_dir, candidate)):
                            model_name = candidate
                            break

            if model_name:
                if not model_name.endswith(".pkl"):
                    model_name += ".pkl"
                model_path = os.path.join(self.models_dir, model_name)
                if os.path.exists(model_path):
                    self.model = joblib.load(model_path)
                    logger.info(f"Loaded model from {model_path}")
            
            scaler_path = os.path.join(self.models_dir, "scaler.pkl")
            feat_cols_path = os.path.join(self.models_dir, "feature_columns.pkl")
            
            if os.path.exists(scaler_path):
                self.scaler = joblib.load(scaler_path)
                    
            if os.path.exists(feat_cols_path):
                self.feature_columns = joblib.load(feat_cols_path)
                    
            logger.info("Predictor components loaded successfully.")
        except Exception as e:
            logger.error(f"Error loading predictor components: {e}")

    def predict(self, feature_dict, is_scaled=False):
        """Makes a prediction based on extracted features.
        
        Args:
            feature_dict (dict): Dictionary mapping feature names to numerical values.
            is_scaled (bool): Set to True if feature_dict is already scaled (e.g. from X_test).
        """
        start_time = time.time()
        
        result = {
            'prediction': 0,
            'probability': 0.0,
            'label': 'NORMAL',
            'processing_time_ms': 0
        }
        
        if not self.model or not self.feature_columns:
            logger.error("Model or feature columns not loaded.")
            return result
            
        try:
            # Extract features matching the exact training columns
            feature_vector = np.array([[float(feature_dict.get(col, 0.0)) for col in self.feature_columns]], dtype=np.float32)
            
            # Scale features if not already scaled
            if not is_scaled and self.scaler is not None:
                feature_vector = self.scaler.transform(feature_vector)
                
            # Predict
            pred = self.model.predict(feature_vector)[0]
            if hasattr(self.model, "predict_proba"):
                prob = self.model.predict_proba(feature_vector)[0][1]
            else:
                prob = float(pred)
                
            result['prediction'] = int(pred)
            result['probability'] = float(prob)
            result['label'] = 'ATTACK' if int(pred) == 1 else 'NORMAL'
            
        except Exception as e:
            logger.error(f"Error making prediction: {e}")
            
        result['processing_time_ms'] = (time.time() - start_time) * 1000
        return result
