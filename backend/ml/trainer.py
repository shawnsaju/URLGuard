"""
trainer.py
==========
Trains a Logistic Regression model on the URL dataset.

Pipeline:
  1. Load urldata.csv (url, label columns)
  2. Extract 15 features per URL via feature_extractor
  3. Scale features with StandardScaler
  4. Train LogisticRegression (C=1.0, max_iter=1000)
  5. Evaluate: accuracy, classification report, confusion matrix
  6. Save model → ml/model.pkl
  7. Save scaler → ml/scaler.pkl

Usage:
    # From the backend/ directory:
    python ml/trainer.py
"""

import os
import sys
import joblib
import numpy as np
import pandas as pd

from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)

# Resolve paths
ML_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(ML_DIR, 'data', 'urldata.csv')
MODEL_PATH = os.path.join(ML_DIR, 'model.pkl')
SCALER_PATH = os.path.join(ML_DIR, 'scaler.pkl')

# Make sure feature_extractor is importable
sys.path.insert(0, os.path.join(ML_DIR, '..'))
from ml.feature_extractor import extract_features, features_to_vector


def load_and_featurize(csv_path: str):
    """Load CSV and extract feature matrix X and label vector y."""
    print(f"[*] Loading dataset from: {csv_path}")
    df = pd.read_csv(csv_path)
    print(f"[*] Total rows: {len(df)} | Columns: {list(df.columns)}")

    # Drop rows with missing URL or label
    df = df.dropna(subset=['url', 'label'])
    df['label'] = df['label'].astype(int)

    print("[*] Extracting features ...")
    feature_vectors = []
    labels = []

    skipped = 0
    for _, row in df.iterrows():
        try:
            features = extract_features(str(row['url']))
            vec = features_to_vector(features)
            feature_vectors.append(vec)
            labels.append(int(row['label']))
        except Exception as e:
            skipped += 1

    if skipped:
        print(f"[!] Skipped {skipped} rows due to errors.")

    X = np.array(feature_vectors, dtype=np.float64)
    y = np.array(labels, dtype=np.int32)

    print(f"[*] Feature matrix shape: {X.shape}")
    print(f"[*] Class distribution — Benign: {(y==0).sum()} | Malicious: {(y==1).sum()}")

    return X, y


def train(csv_path: str = DATA_PATH):
    X, y = load_and_featurize(csv_path)

    # Train / test split (80/20, stratified)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Standardize
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Train Logistic Regression
    print("\n[*] Training Logistic Regression ...")
    model = LogisticRegression(
        C=1.0,
        max_iter=1000,
        solver='lbfgs',
        class_weight='balanced',
        random_state=42,
    )
    model.fit(X_train_scaled, y_train)

    # Evaluate
    y_pred = model.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)

    print(f"\n{'='*50}")
    print(f"  Model Accuracy:  {acc * 100:.2f}%")
    print(f"{'='*50}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Benign', 'Malicious']))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    print()

    # Save artifacts
    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    print(f"[+] Model saved  -> {MODEL_PATH}")
    print(f"[+] Scaler saved -> {SCALER_PATH}")

    return model, scaler


if __name__ == '__main__':
    # Auto-generate dataset if not found
    if not os.path.exists(DATA_PATH):
        print("[!] Dataset not found. Generating synthetic dataset ...")
        from ml.generate_dataset import generate_dataset
        generate_dataset(DATA_PATH)

    train()
