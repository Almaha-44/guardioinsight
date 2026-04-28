"""
Model Registry - Guardio Insight
Centralized tracking of model versions, performance metrics, and rollback.

Expert recommendation: Always version models with metadata for
reproducibility, auditing, and instant rollback to last-known-good model.
"""
import json
import os
import shutil
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(SCRIPT_DIR, "url_detector")
BACKUP_DIR = os.path.join(MODEL_DIR, "backup")
REGISTRY_FILE = os.path.join(MODEL_DIR, "model_registry.json")

MODEL_FILE = os.path.join(MODEL_DIR, "xgboost_model.json")
SCALER_FILE = os.path.join(MODEL_DIR, "scaler.pkl")
FEATURE_NAMES_FILE = os.path.join(MODEL_DIR, "feature_names_v2.pkl")
LABEL_ENCODER_FILE = os.path.join(MODEL_DIR, "label_encoder_v2.pkl")


class ModelRegistry:
    """Registry for tracking XGBoost model versions and enabling rollback."""

    def __init__(self):
        self.registry_file = REGISTRY_FILE
        self._load()

    def _load(self):
        """Load registry from disk."""
        if os.path.exists(self.registry_file):
            try:
                with open(self.registry_file, 'r', encoding='utf-8') as f:
                    self.entries = json.load(f)
            except Exception:
                self.entries = []
        else:
            self.entries = []

    def _save(self):
        """Persist registry to disk."""
        os.makedirs(os.path.dirname(self.registry_file), exist_ok=True)
        with open(self.registry_file, 'w', encoding='utf-8') as f:
            json.dump(self.entries, f, indent=2, ensure_ascii=False)

    def get_all_versions(self) -> list:
        """Return all model versions, newest first."""
        self._load()
        return list(reversed(self.entries))

    def get_active_version(self) -> dict:
        """Return the currently active model version."""
        self._load()
        for entry in reversed(self.entries):
            if entry.get("is_active"):
                return entry
        return None

    def get_version(self, version_id: str) -> dict:
        """Return a specific version by ID."""
        self._load()
        for entry in self.entries:
            if entry["version"] == version_id:
                return entry
        return None

    def rollback(self, version_id: str) -> dict:
        """
        Rollback to a specific model version.
        Restores model files from the backup directory.

        Returns:
            dict with result details, or None if version not found
        """
        self._load()

        target = self.get_version(version_id)
        if not target:
            return {"error": f"Version {version_id} not found"}

        # Find backup files matching this version's timestamp
        ts = target.get("timestamp", "")
        # Extract date portion to find backup files
        version_ts = version_id.replace("v", "")  # e.g., 20260216_031803

        if not os.path.exists(BACKUP_DIR):
            return {"error": "No backup directory found"}

        # Find backup files with matching timestamp
        backup_files = {}
        for fname in os.listdir(BACKUP_DIR):
            if fname.startswith(version_ts):
                # Extract original filename after timestamp_
                original = fname[len(version_ts) + 1:]
                backup_files[original] = os.path.join(BACKUP_DIR, fname)

        if not backup_files:
            return {"error": f"No backup files found for version {version_id}"}

        # Backup current model before rollback
        current_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        os.makedirs(BACKUP_DIR, exist_ok=True)
        for src in [MODEL_FILE, SCALER_FILE, FEATURE_NAMES_FILE, LABEL_ENCODER_FILE]:
            if os.path.exists(src):
                basename = os.path.basename(src)
                dst = os.path.join(BACKUP_DIR, f"{current_ts}_{basename}")
                shutil.copy2(src, dst)

        # Restore from backup
        restored = []
        for original, backup_path in backup_files.items():
            dst = os.path.join(MODEL_DIR, original)
            shutil.copy2(backup_path, dst)
            restored.append(original)
            logger.info(f"Restored {original} from backup")

        # Update registry — mark target as active
        for entry in self.entries:
            entry["is_active"] = False

        # Add rollback entry
        rollback_entry = {
            "version": f"v{current_ts}",
            "timestamp": datetime.now().isoformat(),
            "source": "rollback",
            "accuracy": target.get("accuracy", 0),
            "precision": target.get("precision", 0),
            "recall": target.get("recall", 0),
            "f1_score": target.get("f1_score", 0),
            "samples": target.get("samples", 0),
            "features": target.get("features", 87),
            "notes": f"Rollback to {version_id}",
            "model_file": "xgboost_model.json",
            "is_active": True,
            "rolled_back_from": version_id,
        }
        self.entries.append(rollback_entry)
        self._save()

        return {
            "message": f"Rolled back to {version_id}",
            "restored_files": restored,
            "new_version": rollback_entry["version"],
        }

    def get_performance_history(self) -> list:
        """Return accuracy over time for charting."""
        self._load()
        return [
            {
                "version": e["version"],
                "timestamp": e.get("timestamp", ""),
                "accuracy": e.get("accuracy", 0),
                "source": e.get("source", "unknown"),
                "is_active": e.get("is_active", False),
            }
            for e in self.entries
        ]


def get_registry():
    """Factory function."""
    return ModelRegistry()
