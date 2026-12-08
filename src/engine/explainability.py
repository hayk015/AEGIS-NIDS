"""
Explainability Module for NIDS.
Provides SHAP values (if available) or tree-based feature importance explanations.
"""
import logging
import numpy as np

logger = logging.getLogger(__name__)

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    shap = None
    SHAP_AVAILABLE = False

class ModelExplainer:
    """Explain predictions using SHAP or feature importance analysis."""
    def __init__(self, model, feature_columns):
        self.model = model
        self.feature_columns = feature_columns
        self.explainer = None
        self._init_explainer()

    def _init_explainer(self):
        if not self.model or not SHAP_AVAILABLE:
            return
            
        try:
            self.explainer = shap.TreeExplainer(self.model)
            logger.info("SHAP TreeExplainer initialized.")
        except Exception as e:
            logger.warning(f"Could not initialize TreeExplainer, fallback to feature importances: {e}")
            self.explainer = None

    def explain(self, feature_dict):
        """Generates explanation for a specific prediction."""
        explanation = {
            'top_features': []
        }
        
        if not self.feature_columns:
            return explanation
            
        try:
            features = np.array([[float(feature_dict.get(col, 0.0)) for col in self.feature_columns]])
            
            if self.explainer is not None:
                shap_values = self.explainer.shap_values(features)
                if isinstance(shap_values, list):
                    sv = shap_values[1][0] if len(shap_values) > 1 else shap_values[0][0]
                elif hasattr(shap_values, "shape") and len(shap_values.shape) == 3:
                    sv = shap_values[0, :, 1]
                else:
                    sv = shap_values[0]
                    
                feat_contribs = []
                for i, col in enumerate(self.feature_columns):
                    feat_contribs.append({
                        'name': col,
                        'value': float(features[0][i]),
                        'contribution': float(sv[i])
                    })
                feat_contribs.sort(key=lambda x: abs(x['contribution']), reverse=True)
                explanation['top_features'] = feat_contribs[:5]
            else:
                # Fallback: weight feature value by global importance
                importances = self.get_feature_importance()
                feat_contribs = []
                for col in self.feature_columns:
                    val = float(feature_dict.get(col, 0.0))
                    imp = importances.get(col, 0.0)
                    feat_contribs.append({
                        'name': col,
                        'value': val,
                        'contribution': float(val * imp)
                    })
                feat_contribs.sort(key=lambda x: abs(x['contribution']), reverse=True)
                explanation['top_features'] = feat_contribs[:5]
                
        except Exception as e:
            logger.error(f"Error generating explanation: {e}")
            
        return explanation

    def get_feature_importance(self):
        """Returns global feature importances from the model itself."""
        importances = {}
        if hasattr(self.model, "feature_importances_") and self.feature_columns:
            fi = self.model.feature_importances_
            for i, col in enumerate(self.feature_columns):
                if i < len(fi):
                    importances[col] = float(fi[i])
        return importances
