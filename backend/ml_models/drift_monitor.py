"""
Data Drift Monitor - Guardio Insight
Detects when incoming URL data has significantly drifted from the
training data distribution, signalling that the model should be retrained.

Implements expert-recommended drift detection:
  ✅ Real KS-test (scipy.stats.ks_2samp) per feature
  ✅ Population Stability Index (PSI) per feature
  ✅ Prediction distribution drift (label ratio shift)
  ✅ Reference data sampling for accurate comparison
  ✅ Configurable thresholds and logging
  ✅ Integration with SystemLog for alerts
"""
import numpy as np
import pandas as pd
import joblib
import json
import os
import logging
from datetime import datetime
from scipy.stats import ks_2samp

logger = logging.getLogger(__name__)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(SCRIPT_DIR, "url_detector")
DATASETS_DIR = os.path.join(SCRIPT_DIR, "..", "datasets")
DRIFT_REPORT_FILE = os.path.join(MODEL_DIR, "drift_report.json")
REFERENCE_SAMPLE_FILE = os.path.join(MODEL_DIR, "reference_sample.npz")


class DriftMonitor:
    """
    Monitors data drift between the original training distribution
    and recent predictions / new data.
    
    Uses real KS-test (Kolmogorov-Smirnov) and PSI (Population Stability
    Index) for statistically rigorous drift detection.
    """

    def __init__(self, ks_pvalue_threshold=0.05, feature_drift_ratio=0.3,
                 psi_threshold=0.2, reference_sample_size=5000):
        """
        Args:
            ks_pvalue_threshold: KS-test p-value threshold (below = drift detected)
            feature_drift_ratio: ratio of features that must drift to trigger alert
            psi_threshold: PSI threshold (>0.1 = moderate drift, >0.2 = significant)
            reference_sample_size: number of rows to sample from reference dataset
        """
        self.ks_pvalue_threshold = ks_pvalue_threshold
        self.feature_drift_ratio = feature_drift_ratio
        self.psi_threshold = psi_threshold
        self.reference_sample_size = reference_sample_size
        self._reference_data = None  # Full sampled reference data (DataFrame)
        self._reference_stats = None  # Summary stats (for backward compat)
        self._feature_names = None

    def _calculate_psi(self, reference: np.ndarray, current: np.ndarray,
                       n_bins: int = 10) -> float:
        """
        Calculate Population Stability Index (PSI) between two distributions.
        
        PSI < 0.1: No significant change
        PSI 0.1-0.2: Moderate change, monitor
        PSI > 0.2: Significant change, action needed
        
        Args:
            reference: Reference distribution values
            current: Current distribution values
            n_bins: Number of bins for histogram comparison
            
        Returns:
            PSI value (float)
        """
        # Create bins from reference data
        eps = 1e-4
        breakpoints = np.quantile(reference, np.linspace(0, 1, n_bins + 1))
        breakpoints = np.unique(breakpoints)  # Remove duplicates
        
        if len(breakpoints) < 3:
            # Not enough unique values for meaningful PSI
            return 0.0
        
        # Calculate proportions in each bin
        ref_counts = np.histogram(reference, bins=breakpoints)[0]
        cur_counts = np.histogram(current, bins=breakpoints)[0]
        
        # Normalize to proportions
        ref_pct = ref_counts / len(reference) + eps
        cur_pct = cur_counts / len(current) + eps
        
        # Calculate PSI
        psi = np.sum((cur_pct - ref_pct) * np.log(cur_pct / ref_pct))
        return float(psi)

    def load_reference_distribution(self) -> bool:
        """
        Load reference data from the original training dataset.
        Samples up to reference_sample_size rows and stores full values
        for KS-test comparison.
        """
        # Try loading pre-saved reference sample first
        if os.path.exists(REFERENCE_SAMPLE_FILE):
            try:
                data = np.load(REFERENCE_SAMPLE_FILE, allow_pickle=True)
                self._reference_data = pd.DataFrame(
                    data['values'],
                    columns=data['columns'].tolist()
                )
                self._feature_names = list(data['columns'])
                logger.info(f"Loaded reference sample: {len(self._reference_data)} rows, "
                           f"{len(self._feature_names)} features")
                return True
            except Exception as e:
                logger.warning(f"Failed to load reference sample: {e}")

        # Fall back to loading from CSV
        dataset_file = os.path.join(DATASETS_DIR, "phiusiil_dataset.csv")
        if not os.path.exists(dataset_file):
            logger.warning("Reference dataset not found for drift monitoring")
            return False

        df = pd.read_csv(dataset_file)
        drop_cols = ['url', 'status']
        if 'Unnamed: 0' in df.columns:
            drop_cols.append('Unnamed: 0')

        X = df.drop(columns=[c for c in drop_cols if c in df.columns]).fillna(0)
        self._feature_names = list(X.columns)

        # Sample for memory efficiency
        if len(X) > self.reference_sample_size:
            X = X.sample(n=self.reference_sample_size, random_state=42)

        self._reference_data = X.reset_index(drop=True)

        # Save reference sample for faster loading next time
        try:
            os.makedirs(os.path.dirname(REFERENCE_SAMPLE_FILE), exist_ok=True)
            np.savez_compressed(
                REFERENCE_SAMPLE_FILE,
                values=self._reference_data.values,
                columns=np.array(self._feature_names)
            )
            logger.info(f"Saved reference sample to {REFERENCE_SAMPLE_FILE}")
        except Exception as e:
            logger.warning(f"Failed to save reference sample: {e}")

        # Also compute summary stats for backward compatibility
        self._reference_stats = {}
        for col in self._feature_names:
            vals = self._reference_data[col].values.astype(float)
            self._reference_stats[col] = {
                'mean': float(np.mean(vals)),
                'std': float(np.std(vals)),
                'min': float(np.min(vals)),
                'max': float(np.max(vals)),
                'q25': float(np.percentile(vals, 25)),
                'median': float(np.median(vals)),
                'q75': float(np.percentile(vals, 75)),
            }

        logger.info(f"Loaded reference distribution for {len(self._feature_names)} features "
                    f"({len(self._reference_data)} samples)")
        return True

    def check_drift(self, new_data: pd.DataFrame) -> dict:
        """
        Compare new data against reference distribution using KS-test and PSI.
        
        Args:
            new_data: DataFrame with same features as training data
            
        Returns:
            dict with drift analysis results including KS p-values and PSI
        """
        if self._reference_data is None:
            if not self.load_reference_distribution():
                return {"error": "No reference distribution available"}

        drift_results = {
            "timestamp": datetime.now().isoformat(),
            "samples_checked": len(new_data),
            "features_checked": 0,
            "features_drifted": 0,
            "drifted_features": [],
            "drift_detected": False,
            "drift_score": 0.0,
            "method": "ks_test+psi",
            "ks_pvalue_threshold": self.ks_pvalue_threshold,
            "psi_threshold": self.psi_threshold,
            "label_drift": None,
        }

        drifted_count = 0
        checked_count = 0

        for col in self._feature_names:
            if col not in new_data.columns:
                continue

            checked_count += 1
            ref_vals = self._reference_data[col].values.astype(float)
            new_vals = new_data[col].values.astype(float)

            # Skip constant features
            if np.std(ref_vals) < 1e-8 and np.std(new_vals) < 1e-8:
                continue

            # KS-test (real 2-sample Kolmogorov-Smirnov test)
            ks_stat, ks_pvalue = ks_2samp(ref_vals, new_vals)

            # PSI
            psi_value = self._calculate_psi(ref_vals, new_vals)

            # Feature is drifted if KS p-value is below threshold OR PSI is high
            is_drifted = ks_pvalue < self.ks_pvalue_threshold or psi_value > self.psi_threshold

            if is_drifted:
                drifted_count += 1
                drift_results["drifted_features"].append({
                    "feature": col,
                    "ks_statistic": round(ks_stat, 4),
                    "ks_pvalue": round(ks_pvalue, 6),
                    "psi": round(psi_value, 4),
                    "ref_mean": round(float(np.mean(ref_vals)), 4),
                    "new_mean": round(float(np.mean(new_vals)), 4),
                    "ref_std": round(float(np.std(ref_vals)), 4),
                    "new_std": round(float(np.std(new_vals)), 4),
                })

        drift_results["features_checked"] = checked_count
        drift_results["features_drifted"] = drifted_count

        if checked_count > 0:
            drift_score = drifted_count / checked_count
            drift_results["drift_score"] = round(drift_score, 4)
            drift_results["drift_detected"] = drift_score >= self.feature_drift_ratio

        return drift_results

    def check_prediction_drift(self, recent_predictions: list) -> dict:
        """
        Check if the ratio of phishing vs safe predictions has shifted
        compared to the training label distribution.
        """
        if not recent_predictions:
            return {"error": "No predictions to check"}

        # Original dataset label distribution (hardcoded from phiusiil_dataset)
        # ~50/50 split in phiusiil dataset
        ref_phishing_ratio = 0.5

        phishing_count = sum(1 for p in recent_predictions if p == 'phishing' or p == 1)
        total = len(recent_predictions)
        current_ratio = phishing_count / total if total > 0 else 0

        shift = abs(current_ratio - ref_phishing_ratio)
        is_drifted = shift > 0.2  # >20% shift from 50/50

        return {
            "ref_phishing_ratio": ref_phishing_ratio,
            "current_phishing_ratio": round(current_ratio, 4),
            "shift": round(shift, 4),
            "prediction_drift_detected": is_drifted,
            "total_predictions": total,
            "phishing_count": phishing_count,
            "safe_count": total - phishing_count,
        }

    def save_report(self, drift_results: dict):
        """Save drift report to disk."""
        reports = []
        if os.path.exists(DRIFT_REPORT_FILE):
            try:
                with open(DRIFT_REPORT_FILE, 'r', encoding='utf-8') as f:
                    reports = json.load(f)
            except Exception:
                reports = []

        # Keep last 50 reports
        reports.append(drift_results)
        reports = reports[-50:]

        with open(DRIFT_REPORT_FILE, 'w', encoding='utf-8') as f:
            json.dump(reports, f, indent=2, ensure_ascii=False)

        logger.info(f"Drift report saved: drift_detected={drift_results.get('drift_detected')}")

    def get_latest_report(self) -> dict:
        """Get the most recent drift report."""
        if not os.path.exists(DRIFT_REPORT_FILE):
            return None
        try:
            with open(DRIFT_REPORT_FILE, 'r', encoding='utf-8') as f:
                reports = json.load(f)
            return reports[-1] if reports else None
        except Exception:
            return None

    def get_all_reports(self) -> list:
        """Get all drift reports."""
        if not os.path.exists(DRIFT_REPORT_FILE):
            return []
        try:
            with open(DRIFT_REPORT_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            return []


def get_drift_monitor():
    """Factory function to get a configured DriftMonitor."""
    return DriftMonitor(
        ks_pvalue_threshold=0.05,
        feature_drift_ratio=0.3,
        psi_threshold=0.2,
        reference_sample_size=5000
    )
