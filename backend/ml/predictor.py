"""
predictor.py
============
Loads the trained Logistic Regression model and scaler, then predicts
whether a given URL is malicious or safe.

Usage (from backend directory):
    from ml.predictor import predict_url
    result = predict_url("http://suspicious-login.xyz/verify?token=abc")
    print(result)

Returns a dict:
    {
        'label': 'malicious' | 'safe',
        'confidence': float,       # 0.0 - 1.0
        'risk_score': int,         # 0 - 100
        'features': dict,          # all 15 extracted features
    }
"""

import os
import sys

import joblib
import numpy as np

ML_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(ML_DIR, 'model.pkl')
SCALER_PATH = os.path.join(ML_DIR, 'scaler.pkl')

sys.path.insert(0, os.path.join(ML_DIR, '..'))
from ml.feature_extractor import extract_features, features_to_vector

# Lazy-load model and scaler (cached at module level)
_model = None
_scaler = None


def _load_artifacts():
    """Load model and scaler if not already loaded."""
    global _model, _scaler

    if _model is None or _scaler is None:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                f"Model not found at {MODEL_PATH}. "
                "Please run: python ml/trainer.py"
            )
        if not os.path.exists(SCALER_PATH):
            raise FileNotFoundError(
                f"Scaler not found at {SCALER_PATH}. "
                "Please run: python ml/trainer.py"
            )
        _model = joblib.load(MODEL_PATH)
        _scaler = joblib.load(SCALER_PATH)


def _heuristic_fallback(url: str, features: dict) -> dict:
    """Provide a fast fallback score when the model artifacts are unavailable."""
    score = 0
    if features.get('has_ip_address', 0):
        score += 18
    if not features.get('has_https', 0):
        score += 12
    if features.get('url_length', 0) > 180:
        score += 10
    if features.get('num_subdomains', 0) > 3:
        score += 10
    if features.get('num_special_chars', 0) > 6:
        score += 8
    if features.get('num_hyphens', 0) > 2:
        score += 5
    if features.get('has_suspicious_keywords', 0):
        score += 16
    if features.get('token_entropy', 0.0) > 3.6:
        score += 10
    if features.get('num_at', 0) > 0:
        score += 20

    label = 'malicious' if score >= 55 else 'safe'
    confidence = round(min(0.99, max(0.55, score / 100)), 4)
    risk_score = int(round(min(100, score)))

    return {
        'label': label,
        'confidence': confidence,
        'risk_score': risk_score,
        'features': features,
        'fallback_used': True,
    }


def predict_url(url: str) -> dict:
    """
    Predict maliciousness of a URL.

    Parameters
    ----------
    url : str
        Raw URL string.

    Returns
    -------
    dict
        label, confidence, risk_score, features
    """
    features = extract_features(url)

    try:
        _load_artifacts()
    except Exception:
        return _heuristic_fallback(url, features)

    try:
        vec = np.array(features_to_vector(features), dtype=np.float64).reshape(1, -1)
        vec_scaled = _scaler.transform(vec)
        prediction = _model.predict(vec_scaled)[0]
        probabilities = _model.predict_proba(vec_scaled)[0]

        label = 'malicious' if prediction == 1 else 'safe'
        malicious_prob = float(probabilities[1])
        confidence = round(malicious_prob if label == 'malicious' else (1 - malicious_prob), 4)
        risk_score = int(round(malicious_prob * 100))

        return {
            'label': label,
            'confidence': confidence,
            'risk_score': risk_score,
            'features': features,
            'fallback_used': False,
        }
    except Exception:
        return _heuristic_fallback(url, features)


if __name__ == '__main__':
    # Quick smoke test
    test_urls = [
        'https://www.google.com/search?q=python',
        'https://github.com/django/django',
        'http://192.168.1.1/login.php?redirect=http://evil.com',
        'http://paypal-secure-verify-account.xyz/signin?token=abc123&user=test',
        'http://microsoft-security-alert.com/account/suspended?action=confirm',
        'http://amazon.com/deals/electronics',
    ]

    print("URL Maliciousness Predictor — Smoke Test\n" + "="*50)
    for url in test_urls:
        result = predict_url(url)
        icon = '🔴' if result['label'] == 'malicious' else '🟢'
        print(f"{icon} [{result['label'].upper():10s}] Risk:{result['risk_score']:3d}% | {url[:70]}")
