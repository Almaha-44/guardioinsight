"""
Download Fresh Phishing Dataset and Retrain Model
Uses HuggingFace ealvaradob/phishing-dataset (800k+ URLs, 2025)

UPDATED: Now uses URLDetectorV2.extract_features() for 87 features
(matching production model) and builds on existing model instead of
training from scratch.

Usage:
    python download_fresh_data.py [--sample 5000]
"""
import os
import sys
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
import xgboost as xgb
import joblib
import argparse

# Check if datasets library is installed
try:
    from datasets import load_dataset
except ImportError:
    print("❌ 'datasets' library not installed!")
    print("Run: pip install datasets")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(SCRIPT_DIR, "..")
MODEL_DIR = os.path.join(BACKEND_DIR, "ml_models", "url_detector")
DATASETS_DIR = os.path.join(BACKEND_DIR, "..", "datasets")

MODEL_FILE = os.path.join(MODEL_DIR, "xgboost_model.json")
SCALER_FILE = os.path.join(MODEL_DIR, "scaler.pkl")
FEATURE_NAMES_FILE = os.path.join(MODEL_DIR, "feature_names_v2.pkl")
LABEL_ENCODER_FILE = os.path.join(MODEL_DIR, "label_encoder_v2.pkl")

# Accuracy threshold — model is NOT saved if below this
ACCURACY_THRESHOLD = 0.85

# XGBoost params (same as retrain_url_xgboost.py)
XGBOOST_PARAMS = {
    'max_depth': 10,
    'eta': 0.1,
    'objective': 'binary:logistic',
    'eval_metric': ['logloss', 'auc', 'error'],
    'subsample': 0.8,
    'colsample_bytree': 0.8,
    'min_child_weight': 1,
    'gamma': 0,
    'seed': 42,
}
NUM_BOOST_ROUND = 300
EARLY_STOPPING = 30


def extract_87_features(urls):
    """
    Use URLDetectorV2.extract_features() to extract exactly 87 features
    per URL — same as the production model.
    """
    # Add backend to sys.path
    if BACKEND_DIR not in sys.path:
        sys.path.insert(0, os.path.abspath(BACKEND_DIR))

    from ml_models.url_detector import URLDetectorV2
    detector = URLDetectorV2()

    rows = []
    total = len(urls)
    for i, url in enumerate(urls, 1):
        if i % 100 == 0 or i == total:
            print(f"  ⏳ Extracting 87 features… {i}/{total} ({100*i/total:.1f}%)")
        try:
            df = detector.extract_features(url)
            rows.append(df.iloc[0].to_dict())
        except Exception as e:
            if i <= 5:
                print(f"  ⚠️  Skipping {url[:60]}… ({e})")
            continue

    if not rows:
        return None
    return pd.DataFrame(rows)


def download_and_train(sample_size=5000):
    """Download fresh data from HuggingFace and retrain model with 87 features."""
    print("=" * 60)
    print("🌐 Downloading Fresh Phishing Dataset from HuggingFace")
    print("   Using 87 features (matching production model)")
    print("=" * 60)

    # Download dataset
    print("\n📥 Downloading ealvaradob/phishing-dataset...")
    print("   This may take a few minutes for 800k+ URLs...")

    try:
        dataset = load_dataset("ealvaradob/phishing-dataset", "combined_reduced", trust_remote_code=True)
        df = dataset['train'].to_pandas()
    except Exception as e:
        print(f"❌ Error downloading dataset: {e}")
        return False

    print(f"\n✅ Downloaded {len(df)} samples")
    print(f"📊 Columns: {list(df.columns)}")

    # Get URL and label columns
    url_col = 'url' if 'url' in df.columns else 'text'
    label_col = 'label' if 'label' in df.columns else 'status'

    if url_col not in df.columns:
        print(f"❌ No URL column found! Available: {list(df.columns)}")
        return False

    print(f"\n📊 Label distribution:")
    print(df[label_col].value_counts())

    # Sample for faster processing (87 features are expensive to extract)
    if sample_size and len(df) > sample_size:
        print(f"\n📊 Sampling {sample_size} URLs from {len(df)} total...")
        df = df.sample(n=sample_size, random_state=42)

    # Convert labels
    if df[label_col].dtype == 'object':
        label_map = {'legitimate': 0, 'phishing': 1, 'safe': 0, 'malicious': 1}
        y_raw = df[label_col].map(lambda x: label_map.get(str(x).lower(), 0) if isinstance(x, str) else x)
    else:
        y_raw = df[label_col]

    # Extract 87 features using URLDetectorV2 (same as production!)
    print(f"\n🔧 Extracting 87 features from {len(df)} URLs...")
    print("   (Using URLDetectorV2.extract_features — same as production model)")
    X = extract_87_features(df[url_col].tolist())

    if X is None or len(X) == 0:
        print("❌ No features extracted!")
        return False

    y = y_raw.iloc[:len(X)].values

    print(f"\n📊 Features extracted: {X.shape}")
    print(f"📊 Feature count: {X.shape[1]} (should be 87)")
    feature_names = list(X.columns)

    # Save new dataset
    X_save = X.copy()
    X_save['label'] = y
    output_path = os.path.join(DATASETS_DIR, "fresh_phishing_dataset_v3.csv")
    os.makedirs(DATASETS_DIR, exist_ok=True)
    X_save.to_csv(output_path, index=False)
    print(f"\n💾 Saved dataset to: {output_path}")

    # Fill NaN
    X = X.fillna(0)

    # Train model
    print("\n" + "=" * 60)
    print(f"🤖 Training XGBoost on Fresh Data with {len(feature_names)} Features")
    print("=" * 60)

    # Merge with original dataset to prevent catastrophic forgetting
    original_path = os.path.join(DATASETS_DIR, "phiusiil_dataset.csv")
    if os.path.exists(original_path):
        print("\n📂 Loading original dataset for merging (prevent catastrophic forgetting)...")
        df_orig = pd.read_csv(original_path)
        drop_cols = ['url', 'status']
        if 'Unnamed: 0' in df_orig.columns:
            drop_cols.append('Unnamed: 0')
        X_orig = df_orig.drop(columns=[c for c in drop_cols if c in df_orig.columns])
        le = LabelEncoder()
        y_orig = le.fit_transform(df_orig['status'])
        X_orig = X_orig.fillna(0)

        # Align features
        for col in feature_names:
            if col not in X_orig.columns:
                X_orig[col] = 0
        X_orig = X_orig[feature_names]

        # Merge
        X = pd.concat([X_orig, X], ignore_index=True)
        y = np.concatenate([y_orig, y])
        print(f"📊 Merged: {len(X_orig)} original + {len(X) - len(X_orig)} new = {len(X)} total")

    # Train-test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"\n📊 Training samples: {len(X_train)}")
    print(f"📊 Test samples: {len(X_test)}")

    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # XGBoost training — build on existing model if available
    dtrain = xgb.DMatrix(X_train_scaled, label=y_train, feature_names=feature_names)
    dtest = xgb.DMatrix(X_test_scaled, label=y_test, feature_names=feature_names)

    xgb_model_arg = None
    if os.path.exists(MODEL_FILE):
        print("\n📦 Loading existing model (building on it, not from scratch)...")
        xgb_model_arg = xgb.Booster()
        xgb_model_arg.load_model(MODEL_FILE)
    else:
        print("\n⚠️  No existing model found — training from scratch (initial training)")

    evallist = [(dtrain, 'train'), (dtest, 'eval')]
    model = xgb.train(
        XGBOOST_PARAMS,
        dtrain,
        num_boost_round=NUM_BOOST_ROUND,
        evals=evallist,
        early_stopping_rounds=EARLY_STOPPING,
        verbose_eval=50,
        xgb_model=xgb_model_arg,
    )

    # Evaluate
    y_pred_proba = model.predict(dtest)
    y_pred = (y_pred_proba > 0.5).astype(int)

    print("\n" + "=" * 60)
    print(f"📊 Model Performance ({len(feature_names)} Features)")
    print("=" * 60)

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    print(f"✅ Accuracy:  {accuracy * 100:.2f}%")
    print(f"✅ Precision: {precision * 100:.2f}%")
    print(f"✅ Recall:    {recall * 100:.2f}%")
    print(f"✅ F1-Score:  {f1 * 100:.2f}%")

    print("\n📊 Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Safe', 'Phishing']))

    # Safety check
    if accuracy < ACCURACY_THRESHOLD:
        print(f"\n⚠️  Accuracy ({accuracy*100:.2f}%) below threshold ({ACCURACY_THRESHOLD*100:.0f}%).")
        print("❌ Model NOT saved. Production model unchanged.")
        return False

    # Feature importance
    print("\n📊 Top 10 Important Features:")
    importance = model.get_score(importance_type='gain')
    sorted_importance = sorted(importance.items(), key=lambda x: x[1], reverse=True)[:10]
    for i, (feat, score) in enumerate(sorted_importance, 1):
        print(f"   {i}. {feat}: {score:.2f}")

    # Backup existing model
    if os.path.exists(MODEL_FILE):
        import shutil
        from datetime import datetime
        backup_dir = os.path.join(MODEL_DIR, "backup")
        os.makedirs(backup_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        for src in [MODEL_FILE, SCALER_FILE, FEATURE_NAMES_FILE]:
            if os.path.exists(src):
                dst = os.path.join(backup_dir, f"{ts}_{os.path.basename(src)}")
                shutil.copy2(src, dst)
        print(f"\n📦 Backup created: backup/{ts}_*")

    # Save model
    os.makedirs(MODEL_DIR, exist_ok=True)
    model.save_model(MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)
    joblib.dump(feature_names, FEATURE_NAMES_FILE)

    print(f"\n💾 Model saved!")
    print(f"   📁 {MODEL_FILE}")
    print(f"   📁 {SCALER_FILE}")
    print(f"   📁 {FEATURE_NAMES_FILE}")
    print(f"\n🎉 Training on fresh data with {len(feature_names)} features complete!")

    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Download fresh phishing data and retrain")
    parser.add_argument("--sample", type=int, default=5000,
                        help="Number of URLs to sample (default: 5000, 0=all)")
    args = parser.parse_args()

    sample = args.sample if args.sample > 0 else None
    download_and_train(sample_size=sample)
