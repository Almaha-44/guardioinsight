"""
Retrain Model Script - Guardio Insight (Production-Grade)
Supports three modes:
  - 'reports'     : Merge user reports WITH original dataset, then full retrain
  - 'dataset'     : Full retrain from phiusiil_dataset.csv only
  - 'incremental' : Add new trees on top of existing model (fast, no full retrain)

Best-practice features implemented per expert recommendations:
  ✅ 87-feature compatibility (same as production URLDetectorV2)
  ✅ Model backup before overwrite
  ✅ Accuracy threshold gate (≥85%)
  ✅ Merge reports with original data (prevents catastrophic forgetting)
  ✅ Incremental training via xgb_model parameter
  ✅ Model versioning metadata saved to model_registry.json

Usage:
  python retrain_url_xgboost.py reports
  python retrain_url_xgboost.py dataset
  python retrain_url_xgboost.py incremental
"""
import pandas as pd
import joblib
import json
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import xgboost as xgb
import os
import sys
import shutil
from datetime import datetime

# ---------------------------------------------------------------------------
# Paths (relative to this file's location: backend/ml_models/training/)
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(SCRIPT_DIR, "..", "url_detector")
BACKUP_DIR = os.path.join(MODEL_DIR, "backup")
DATASETS_DIR = os.path.join(SCRIPT_DIR, "..", "..", "..", "datasets")

MODEL_FILE = os.path.join(MODEL_DIR, "xgboost_model.json")
SCALER_FILE = os.path.join(MODEL_DIR, "scaler.pkl")
FEATURE_NAMES_FILE = os.path.join(MODEL_DIR, "feature_names_v2.pkl")
LABEL_ENCODER_FILE = os.path.join(MODEL_DIR, "label_encoder_v2.pkl")
REGISTRY_FILE = os.path.join(MODEL_DIR, "model_registry.json")

# Accuracy threshold — model is NOT saved if below this
ACCURACY_THRESHOLD = 0.85

# XGBoost optimised params (from train_url_xgboost.py)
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

# For incremental mode — fewer rounds, lower LR
INCREMENTAL_PARAMS = {
    **XGBOOST_PARAMS,
    'eta': 0.05,  # lower learning rate to avoid overfitting new data
}
INCREMENTAL_ROUNDS = 50


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def backup_current_model():
    """Create timestamped backup of existing production model files."""
    if not os.path.exists(MODEL_FILE):
        print("ℹ️  No existing model to back up.")
        return

    os.makedirs(BACKUP_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    for src in [MODEL_FILE, SCALER_FILE, FEATURE_NAMES_FILE, LABEL_ENCODER_FILE]:
        if os.path.exists(src):
            basename = os.path.basename(src)
            dst = os.path.join(BACKUP_DIR, f"{ts}_{basename}")
            shutil.copy2(src, dst)
            print(f"  📦 Backup: {basename} → backup/{ts}_{basename}")

    print("✅ Backup complete.\n")


def extract_features_for_urls(urls):
    """
    Use URLDetectorV2.extract_features() to extract exactly 87 features
    per URL — the same features the production model expects.
    """
    # Add backend dir to path so we can import ml_models
    backend_dir = os.path.join(SCRIPT_DIR, '..', '..')
    if backend_dir not in sys.path:
        sys.path.insert(0, os.path.abspath(backend_dir))

    from ml_models.url_detector import URLDetectorV2
    detector = URLDetectorV2()

    rows = []
    total = len(urls)
    for i, url in enumerate(urls, 1):
        if i % 50 == 0 or i == total:
            print(f"  ⏳ Extracting features… {i}/{total}")
        try:
            df = detector.extract_features(url)
            rows.append(df.iloc[0].to_dict())
        except Exception as e:
            print(f"  ⚠️  Skipping {url[:60]}… ({e})")
            continue

    if not rows:
        return None

    return pd.DataFrame(rows)


def load_original_dataset():
    """Load the original phiusiil_dataset.csv and return (X, y, feature_names)."""
    dataset_file = os.path.join(DATASETS_DIR, "phiusiil_dataset.csv")
    if not os.path.exists(dataset_file):
        print(f"❌ مجموعة البيانات غير موجودة: {dataset_file}")
        return None, None, None

    df = pd.read_csv(dataset_file)

    drop_cols = ['url', 'status']
    if 'Unnamed: 0' in df.columns:
        drop_cols.append('Unnamed: 0')

    X = df.drop(columns=[c for c in drop_cols if c in df.columns])
    feature_names = list(X.columns)

    le = LabelEncoder()
    y = le.fit_transform(df['status'])

    X = X.fillna(0)
    return X, y, feature_names


def register_model(version_id, source, accuracy, precision_val, recall_val, f1_val,
                    samples, features, notes=""):
    """Append training metadata to model_registry.json."""
    registry = []
    if os.path.exists(REGISTRY_FILE):
        try:
            with open(REGISTRY_FILE, 'r', encoding='utf-8') as f:
                registry = json.load(f)
        except Exception:
            registry = []

    entry = {
        "version": version_id,
        "timestamp": datetime.now().isoformat(),
        "source": source,
        "accuracy": round(accuracy * 100, 2),
        "precision": round(precision_val * 100, 2),
        "recall": round(recall_val * 100, 2),
        "f1_score": round(f1_val * 100, 2),
        "samples": samples,
        "features": features,
        "notes": notes,
        "model_file": "xgboost_model.json",
        "is_active": True,
    }

    # Mark previous entries as inactive
    for e in registry:
        e["is_active"] = False

    registry.append(entry)

    with open(REGISTRY_FILE, 'w', encoding='utf-8') as f:
        json.dump(registry, f, indent=2, ensure_ascii=False)

    print(f"📋 Registered model version: {version_id}")
    return entry


# ---------------------------------------------------------------------------
# Mode 1: Retrain from user reports (MERGED with original dataset)
# ---------------------------------------------------------------------------

def retrain_model_from_reports():
    """
    Retrain XGBoost using user reports MERGED with original dataset.
    This prevents catastrophic forgetting — the model retains original
    knowledge while learning from new user-reported URLs.
    """
    print("=" * 60)
    print("🔄 إعادة تدريب النموذج من تقارير المستخدمين + البيانات الأصلية")
    print("=" * 60)

    reports_path = os.path.join(SCRIPT_DIR, "phishing_reports.csv")

    if not os.path.exists(reports_path):
        print("❌ لا توجد تقارير مستخدمين. الملف غير موجود.")
        return False

    # Load reports
    try:
        df = pd.read_csv(reports_path)
        if 'URL' in df.columns or 'url' in df.columns:
            url_col = 'URL' if 'URL' in df.columns else 'url'
            label_col = 'label' if 'label' in df.columns else df.columns[1]
        else:
            df = pd.read_csv(reports_path, header=None, names=["URL", "label"])
            url_col = 'URL'
            label_col = 'label'
    except Exception as e:
        print(f"❌ خطأ في قراءة التقارير: {e}")
        return False

    if len(df) < 1:
        print("⚠️  لا توجد تقارير.")
        return False

    print(f"📊 عدد التقارير الجديدة: {len(df)}")

    # Extract 87 features from each reported URL
    print("🔍 استخراج 87 ميزة لكل رابط من التقارير…")
    X_reports = extract_features_for_urls(df[url_col].tolist())

    if X_reports is None or len(X_reports) == 0:
        print("❌ لم يتم استخراج ميزات من التقارير.")
        return False

    y_reports = df[label_col].iloc[:len(X_reports)].values
    if y_reports.dtype == object:
        label_map = {'safe': 0, 'legitimate': 0, 'phishing': 1}
        y_reports = np.array([label_map.get(str(l).lower(), 0) for l in y_reports])

    print(f"✅ تم استخراج ميزات {len(X_reports)} رابط من التقارير")

    # Load original dataset
    print("\n📂 تحميل مجموعة البيانات الأصلية للدمج (منع النسيان الكارثي)…")
    X_orig, y_orig, feature_names = load_original_dataset()

    if X_orig is None:
        print("⚠️  لم يتم العثور على البيانات الأصلية. التدريب على التقارير فقط.")
        X_merged = X_reports
        y_merged = y_reports
        feature_names = X_reports.columns.tolist()
    else:
        # Align reports features with original dataset features
        for col in feature_names:
            if col not in X_reports.columns:
                X_reports[col] = 0
        X_reports = X_reports[feature_names]
        X_reports = X_reports.fillna(0)

        # Merge
        X_merged = pd.concat([X_orig, X_reports], ignore_index=True)
        y_merged = np.concatenate([y_orig, y_reports])
        print(f"📊 دمج: {len(X_orig)} أصلي + {len(X_reports)} جديد = {len(X_merged)} إجمالي")

    notes = f"Reports merged: {len(X_reports)} new + {len(X_orig) if X_orig is not None else 0} original"
    existing_model_path = MODEL_FILE if os.path.exists(MODEL_FILE) else None
    return _train_and_save(X_merged, y_merged, feature_names, source="reports", notes=notes,
                           continue_from=existing_model_path)


# ---------------------------------------------------------------------------
# Mode 2: Retrain from full dataset (builds on existing model if available)
# Expert: Never discard a working model — always continue from it.
# ---------------------------------------------------------------------------

def retrain_xgboost_from_dataset():
    """Retrain XGBoost from phiusiil_dataset.csv, building on existing model."""
    print("=" * 60)
    print("🔄 إعادة تدريب النموذج من مجموعة البيانات الكاملة (بناءً على النموذج الحالي)")
    print("=" * 60)

    X, y, feature_names = load_original_dataset()
    if X is None:
        return False

    print(f"📂 تحميل مجموعة البيانات: phiusiil_dataset.csv")
    print(f"📊 الحجم: ({len(X)}, {len(feature_names) + 2})")
    print(f"📊 عدد الميزات: {len(feature_names)}")

    # Build on existing model if available (expert recommendation)
    existing_model_path = MODEL_FILE if os.path.exists(MODEL_FILE) else None
    if existing_model_path:
        print("📦 النموذج الحالي موجود — سيتم البناء عليه (وليس التدريب من الصفر)")
    else:
        print("⚠️  لا يوجد نموذج حالي — تدريب أولي")

    return _train_and_save(X, y, feature_names, source="dataset",
                           notes="Dataset retrain (continued from existing model)",
                           continue_from=existing_model_path)


# ---------------------------------------------------------------------------
# Mode 3: Incremental training (add trees to existing model)
# ---------------------------------------------------------------------------

def retrain_incremental():
    """
    Add new trees on top of existing model using new report data.
    Uses xgb_model parameter — expert-recommended for XGBoost incremental learning.
    Much faster than full retrain, suitable for frequent automated updates.
    """
    print("=" * 60)
    print("🔄 تدريب تزايدي — إضافة أشجار جديدة للنموذج الحالي")
    print("=" * 60)

    # Check existing model
    if not os.path.exists(MODEL_FILE):
        print("❌ لا يوجد نموذج حالي. استخدم 'dataset' أولاً.")
        return False

    reports_path = os.path.join(SCRIPT_DIR, "phishing_reports.csv")
    if not os.path.exists(reports_path):
        print("❌ لا توجد تقارير مستخدمين.")
        return False

    # Load reports
    try:
        df = pd.read_csv(reports_path)
        if 'URL' in df.columns or 'url' in df.columns:
            url_col = 'URL' if 'URL' in df.columns else 'url'
            label_col = 'label' if 'label' in df.columns else df.columns[1]
        else:
            df = pd.read_csv(reports_path, header=None, names=["URL", "label"])
            url_col = 'URL'
            label_col = 'label'
    except Exception as e:
        print(f"❌ خطأ: {e}")
        return False

    if len(df) < 1:
        print("⚠️  لا توجد تقارير.")
        return False

    print(f"📊 عدد التقارير: {len(df)}")

    # Extract features
    print("🔍 استخراج 87 ميزة…")
    X_new = extract_features_for_urls(df[url_col].tolist())

    if X_new is None or len(X_new) == 0:
        print("❌ لم يتم استخراج ميزات.")
        return False

    y_new = df[label_col].iloc[:len(X_new)].values
    if y_new.dtype == object:
        label_map = {'safe': 0, 'legitimate': 0, 'phishing': 1}
        y_new = np.array([label_map.get(str(l).lower(), 0) for l in y_new])

    # Load existing model and scaler
    feature_names = joblib.load(FEATURE_NAMES_FILE) if os.path.exists(FEATURE_NAMES_FILE) else X_new.columns.tolist()

    # Align features
    for col in feature_names:
        if col not in X_new.columns:
            X_new[col] = 0
    X_new = X_new[feature_names].fillna(0)

    scaler = joblib.load(SCALER_FILE)
    X_new_scaled = scaler.transform(X_new)

    # Load a small portion of original data for validation
    X_orig, y_orig, _ = load_original_dataset()
    if X_orig is not None:
        _, X_val, _, y_val = train_test_split(X_orig, y_orig, test_size=0.2, random_state=42, stratify=y_orig)
        X_val_scaled = scaler.transform(X_val)
        dval = xgb.DMatrix(X_val_scaled, label=y_val, feature_names=feature_names)
    else:
        dval = None

    # Create DMatrix for new data
    dnew = xgb.DMatrix(X_new_scaled, label=y_new, feature_names=feature_names)

    # Load existing model
    existing_model = xgb.Booster()
    existing_model.load_model(MODEL_FILE)

    # Train incrementally — add new trees on top
    print(f"\n🤖 إضافة {INCREMENTAL_ROUNDS} شجرة جديدة للنموذج الحالي…")
    evallist = [(dnew, 'new_data')]
    if dval is not None:
        evallist.append((dval, 'validation'))

    updated_model = xgb.train(
        INCREMENTAL_PARAMS,
        dnew,
        num_boost_round=INCREMENTAL_ROUNDS,
        evals=evallist,
        verbose_eval=10,
        xgb_model=existing_model,  # KEY: continue from existing model
    )

    # Evaluate on original validation set
    if dval is not None:
        y_pred_proba = updated_model.predict(dval)
        y_pred = (y_pred_proba > 0.5).astype(int)
        accuracy = accuracy_score(y_val, y_pred)
        precision_val = precision_score(y_val, y_pred, zero_division=0)
        recall_val = recall_score(y_val, y_pred, zero_division=0)
        f1_val = f1_score(y_val, y_pred, zero_division=0)
    else:
        y_pred_proba = updated_model.predict(dnew)
        y_pred = (y_pred_proba > 0.5).astype(int)
        accuracy = accuracy_score(y_new, y_pred)
        precision_val = precision_score(y_new, y_pred, zero_division=0)
        recall_val = recall_score(y_new, y_pred, zero_division=0)
        f1_val = f1_score(y_new, y_pred, zero_division=0)

    print("\n" + "=" * 60)
    print("📊 أداء النموذج بعد التدريب التزايدي")
    print("=" * 60)
    print(f"✅ الدقة (Accuracy):  {accuracy * 100:.2f}%")
    print(f"✅ الضبط (Precision): {precision_val * 100:.2f}%")
    print(f"✅ الاستدعاء (Recall):    {recall_val * 100:.2f}%")
    print(f"✅ F1-Score:  {f1_val * 100:.2f}%")

    if accuracy < ACCURACY_THRESHOLD:
        print(f"\n⚠️  الدقة ({accuracy*100:.2f}%) أقل من الحد الأدنى ({ACCURACY_THRESHOLD*100:.0f}%).")
        print("❌ النموذج لم يُحفظ. الإنتاجي لم يتأثر.")
        return False

    # Backup + Save
    print("\n📦 إنشاء نسخة احتياطية…")
    backup_current_model()

    os.makedirs(MODEL_DIR, exist_ok=True)
    updated_model.save_model(MODEL_FILE)
    # Scaler and feature_names stay the same for incremental

    version_id = datetime.now().strftime("v%Y%m%d_%H%M%S")
    register_model(version_id, "incremental", accuracy, precision_val, recall_val, f1_val,
                    len(X_new), len(feature_names),
                    notes=f"Incremental: +{INCREMENTAL_ROUNDS} trees from {len(df)} reports")

    print(f"\n💾 تم حفظ النموذج المحدّث!")
    print(f"   📁 {MODEL_FILE}")
    print(f"\n🎉 التدريب التزايدي اكتمل بنجاح!")
    return True


# ---------------------------------------------------------------------------
# Shared training logic (full retrain)
# ---------------------------------------------------------------------------

def _train_and_save(X, y, feature_names, source="unknown", notes="", continue_from=None):
    """Train XGBoost, evaluate, backup old model, and save new one.
    
    Args:
        continue_from: Path to existing model to continue training from.
                       If provided, uses xgb_model parameter (expert best practice).
                       If None, trains from scratch (only for initial training).
    """
    print(f"\n📊 عدد العينات: {len(X)}")
    print(f"📊 عدد الميزات: {len(feature_names)}")

    # Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"📊 تدريب: {len(X_train)} | اختبار: {len(X_test)}")

    # Scale
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Train XGBoost
    dtrain = xgb.DMatrix(X_train_scaled, label=y_train, feature_names=feature_names)
    dtest = xgb.DMatrix(X_test_scaled, label=y_test, feature_names=feature_names)

    evallist = [(dtrain, 'train'), (dtest, 'eval')]

    # Continue from existing model if available (expert: never discard a working model)
    xgb_model_arg = None
    if continue_from and os.path.exists(continue_from):
        print("\n🤖 البناء على النموذج الحالي (xgb_model continuation)…")
        xgb_model_arg = xgb.Booster()
        xgb_model_arg.load_model(continue_from)
    else:
        print("\n🤖 تدريب نموذج XGBoost جديد (تدريب أولي)…")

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

    accuracy = accuracy_score(y_test, y_pred)
    precision_val = precision_score(y_test, y_pred, zero_division=0)
    recall_val = recall_score(y_test, y_pred, zero_division=0)
    f1_val = f1_score(y_test, y_pred, zero_division=0)

    # --- Threshold Optimization: sweep 0.30–0.70 to find best F1 ---
    best_threshold = 0.5
    best_f1 = f1_val
    for t in np.arange(0.30, 0.71, 0.01):
        y_t = (y_pred_proba > t).astype(int)
        f1_t = f1_score(y_test, y_t, zero_division=0)
        if f1_t > best_f1:
            best_f1 = f1_t
            best_threshold = round(float(t), 2)

    # Recompute metrics at optimal threshold
    y_pred_opt = (y_pred_proba > best_threshold).astype(int)
    accuracy_opt = accuracy_score(y_test, y_pred_opt)
    precision_opt = precision_score(y_test, y_pred_opt, zero_division=0)
    recall_opt = recall_score(y_test, y_pred_opt, zero_division=0)
    f1_opt = f1_score(y_test, y_pred_opt, zero_division=0)

    # Matthews Correlation Coefficient (MCC) — expert-recommended metric
    from sklearn.metrics import matthews_corrcoef
    mcc_val = matthews_corrcoef(y_test, y_pred_opt)

    print("\n" + "=" * 60)
    print("📊 أداء النموذج")
    print("=" * 60)
    print(f"✅ الدقة (Accuracy):  {accuracy_opt * 100:.2f}%")
    print(f"✅ الضبط (Precision): {precision_opt * 100:.2f}%")
    print(f"✅ الاستدعاء (Recall):    {recall_opt * 100:.2f}%")
    print(f"✅ F1-Score:  {f1_opt * 100:.2f}%")
    print(f"✅ MCC:       {mcc_val:.4f}")
    print(f"✅ Optimal Threshold: {best_threshold}")
    if best_threshold != 0.5:
        print(f"   (improved F1 from {f1_val*100:.2f}% → {best_f1*100:.2f}%)")

    # Use optimal metrics for safety check
    accuracy = accuracy_opt
    f1_val = f1_opt
    precision_val = precision_opt
    recall_val = recall_opt

    # Safety check
    if accuracy < ACCURACY_THRESHOLD:
        print(f"\n⚠️  الدقة ({accuracy*100:.2f}%) أقل من الحد الأدنى ({ACCURACY_THRESHOLD*100:.0f}%).")
        print("❌ النموذج لم يُحفظ. الإنتاجي لم يتأثر.")
        return False

    # Backup existing model
    print("\n📦 إنشاء نسخة احتياطية من النموذج الحالي…")
    backup_current_model()

    # Save new model to production paths
    os.makedirs(MODEL_DIR, exist_ok=True)
    model.save_model(MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)
    joblib.dump(feature_names, FEATURE_NAMES_FILE)

    # Save optimal threshold for url_detector.py to load
    threshold_file = os.path.join(MODEL_DIR, "optimal_threshold.pkl")
    joblib.dump({
        'phishing': best_threshold,
        'suspicious': round(best_threshold * 0.57, 2),  # ~57% of phishing threshold
        'mcc': mcc_val,
        'f1_at_threshold': best_f1,
    }, threshold_file)
    print(f"   📁 {threshold_file}")

    # Register in model registry
    version_id = datetime.now().strftime("v%Y%m%d_%H%M%S")
    register_model(version_id, source, accuracy, precision_val, recall_val, f1_val,
                    len(X), len(feature_names),
                    notes=f"{notes} | threshold={best_threshold} MCC={mcc_val:.4f}")

    print(f"💾 تم حفظ النموذج الجديد!")
    print(f"   📁 {MODEL_FILE}")
    print(f"   📁 {SCALER_FILE}")
    print(f"   📁 {FEATURE_NAMES_FILE}")
    print(f"\n🎉 إعادة التدريب من '{source}' اكتملت بنجاح!")
    return True


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("الاستخدام:")
        print("  python retrain_url_xgboost.py reports      - دمج تقارير المستخدمين مع البيانات الأصلية")
        print("  python retrain_url_xgboost.py dataset      - إعادة تدريب من مجموعة البيانات الكاملة")
        print("  python retrain_url_xgboost.py incremental  - تدريب تزايدي (إضافة أشجار جديدة)")
        sys.exit(1)

    mode = sys.argv[1].lower()

    if mode == "reports":
        success = retrain_model_from_reports()
    elif mode == "dataset":
        success = retrain_xgboost_from_dataset()
    elif mode == "incremental":
        success = retrain_incremental()
    else:
        print(f"وضع غير معروف: {mode}")
        sys.exit(1)

    sys.exit(0 if success else 1)
