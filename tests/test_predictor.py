"""
Unit tests for Predictor component.
"""
import os
import unittest
import joblib
from src.predictor import Predictor

class TestPredictor(unittest.TestCase):
    
    def setUp(self):
        self.predictor = Predictor()
        
    def test_predictor_model_loaded(self):
        self.assertIsNotNone(self.predictor.model)
        self.assertIsNotNone(self.predictor.scaler)
        self.assertIsNotNone(self.predictor.feature_columns)
        self.assertGreater(len(self.predictor.feature_columns), 0)

    def test_predict_schema(self):
        dummy_feats = {col: 0.0 for col in self.predictor.feature_columns}
        res = self.predictor.predict(dummy_feats, is_scaled=False)
        
        self.assertIn('prediction', res)
        self.assertIn('probability', res)
        self.assertIn('label', res)
        self.assertIn('processing_time_ms', res)
        self.assertIn(res['label'], ['NORMAL', 'ATTACK'])
        self.assertGreaterEqual(res['probability'], 0.0)
        self.assertLessEqual(res['probability'], 1.0)
        self.assertGreaterEqual(res['processing_time_ms'], 0.0)

    def test_models_switching(self):
        for model_name in ["xgboost", "random_forest", "extra_trees"]:
            p = Predictor(model_name=model_name)
            self.assertIsNotNone(p.model)
            dummy_feats = {col: 1.0 for col in p.feature_columns}
            res = p.predict(dummy_feats, is_scaled=False)
            self.assertIn(res['label'], ['NORMAL', 'ATTACK'])

if __name__ == "__main__":
    unittest.main()
