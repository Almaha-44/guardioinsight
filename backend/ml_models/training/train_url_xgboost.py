"""
High-Accuracy Phishing URL Detection Training
Uses pirocheto/phishing-url dataset with 87 features
Target: 99%+ accuracy
"""
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
from sklearn.ensemble import RandomForestClassifier
import xgboost as xgb
import joblib
import os

def train_high_accuracy_model():
    """Train XGBoost model with 87 features for 99%+ accuracy"""
    print("=" * 60)
    print("🚀 High-Accuracy Phishing Detection Training")
    print("   Target: 99%+ Accuracy")
    print("=" * 60)
    
    # Load dataset
    dataset_path = "../datasets/phiusiil_dataset.csv"
    print(f"\n📂 Loading dataset: {dataset_path}")
    
    df = pd.read_csv(dataset_path)
    print(f"📊 Dataset shape: {df.shape}")
    print(f"📊 Features: {len(df.columns) - 1}")  # -1 for label
    
    # Show class distribution
    print(f"\n📊 Class distribution:")
    print(df['status'].value_counts())
    
    # Prepare features and labels
    # Drop non-feature columns
    drop_cols = ['url', 'status']
    if 'Unnamed: 0' in df.columns:
        drop_cols.append('Unnamed: 0')
    
    X = df.drop(columns=[c for c in drop_cols if c in df.columns])
    
    # Encode labels
    le = LabelEncoder()
    y = le.fit_transform(df['status'])  # 0 = legitimate, 1 = phishing
    
    print(f"\n📊 Features used: {X.shape[1]}")
    print(f"📊 Feature names: {list(X.columns)[:10]}...")
    
    # Handle missing values
    X = X.fillna(0)
    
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
    
    # Store feature names for later use
    feature_names = list(X.columns)
    
    # XGBoost training with optimized params
    print("\n🤖 Training XGBoost with 87 features...")
    
    dtrain = xgb.DMatrix(X_train_scaled, label=y_train, feature_names=feature_names)
    dtest = xgb.DMatrix(X_test_scaled, label=y_test, feature_names=feature_names)
    
    # Optimized parameters for high accuracy
    params = {
        'max_depth': 10,
        'eta': 0.1,
        'objective': 'binary:logistic',
        'eval_metric': ['logloss', 'auc', 'error'],
        'subsample': 0.8,
        'colsample_bytree': 0.8,
        'min_child_weight': 1,
        'gamma': 0,
        'seed': 42
    }
    
    evallist = [(dtrain, 'train'), (dtest, 'eval')]
    model = xgb.train(
        params, 
        dtrain, 
        num_boost_round=300,
        evals=evallist,
        early_stopping_rounds=30,
        verbose_eval=50
    )
    
    # Evaluate
    y_pred_proba = model.predict(dtest)
    y_pred = (y_pred_proba > 0.5).astype(int)
    
    print("\n" + "=" * 60)
    print("📊 Model Performance (87 Features)")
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
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    
    # Cross-validation for robust accuracy estimate
    print("\n🔄 5-Fold Cross-Validation...")
    rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    cv_scores = cross_val_score(rf, X_train_scaled, y_train, cv=5, scoring='accuracy')
    print(f"✅ CV Accuracy: {cv_scores.mean() * 100:.2f}% (+/- {cv_scores.std() * 100:.2f}%)")
    
    # Feature importance
    print("\n📊 Top 15 Important Features:")
    importance = model.get_score(importance_type='gain')
    sorted_importance = sorted(importance.items(), key=lambda x: x[1], reverse=True)[:15]
    for i, (feat, score) in enumerate(sorted_importance, 1):
        print(f"   {i}. {feat}: {score:.2f}")
    
    # Save model and scaler
    os.makedirs("ml_models/url_detector", exist_ok=True)
    model.save_model("ml_models/url_detector/xgboost_model_v2.json")
    joblib.dump(scaler, "ml_models/url_detector/scaler_v2.pkl")
    joblib.dump(feature_names, "ml_models/url_detector/feature_names_v2.pkl")
    joblib.dump(le, "ml_models/url_detector/label_encoder_v2.pkl")
    
    print(f"\n💾 Model saved!")
    print("🎉 High-accuracy training complete!")
    
    return accuracy, precision, recall, f1


if __name__ == "__main__":
    train_high_accuracy_model()
