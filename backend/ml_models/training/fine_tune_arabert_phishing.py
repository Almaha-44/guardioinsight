"""
Production Arabic Phishing Detector — Fine-tune AraBERTv2
==========================================================

Fine-tunes aubmindlab/bert-base-arabertv2 on combined Arabic phishing datasets
from Kaggle for production-grade phishing detection.

Datasets:
  1. Arabic Phishing and Legitimate Emails (Kaggle, 1250 samples)
  2. APEC English/Arabic Phishing Email Corpus (Kaggle, 300 samples)
  Total after dedup: ~1,550 unique samples

Expert best practices applied:
  - AraBERT-specific preprocessing (normalization, diacritics removal)
  - Stratified train/val/test split (70/15/15)
  - Learning rate: 2e-5 (recommended for BERT fine-tuning)
  - Epochs: 5 with early stopping (patience=2)
  - Class weight balancing for imbalanced data
  - Comprehensive evaluation with classification report

Usage:
    python fine_tune_arabert_phishing.py [--epochs 5] [--batch_size 16] [--lr 2e-5]

Output:
    Saves the fine-tuned model to ml_models/arabic_detector/
"""
import os
import sys
import re
import json
import argparse
import logging
from pathlib import Path

import torch
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, f1_score, confusion_matrix

from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
    TrainingArguments,
    Trainer,
    EarlyStoppingCallback
)
from datasets import Dataset

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Base paths
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(SCRIPT_DIR, '..', '..')
PROJECT_DIR = os.path.join(BACKEND_DIR, '..')
DATASETS_DIR = os.path.join(PROJECT_DIR, 'datasets', 'arabic_text')
OUTPUT_DIR = os.path.join(BACKEND_DIR, 'ml_models', 'arabic_detector')


# ============================================================
# Arabic Text Preprocessing (Expert Best Practice for AraBERT)
# ============================================================
def preprocess_arabic(text: str) -> str:
    """
    AraBERT-recommended preprocessing for Arabic text:
    1. Remove diacritics (tashkeel)
    2. Normalize hamza forms
    3. Normalize alef forms
    4. Remove tatweel (kashida)
    5. Remove extra whitespace
    6. Normalize punctuation
    """
    if not isinstance(text, str) or not text.strip():
        return ""

    # Remove diacritics (tashkeel)
    text = re.sub(r'[\u0617-\u061A\u064B-\u0652]', '', text)

    # Normalize hamza
    text = re.sub(r'[إأآا]', 'ا', text)
    text = re.sub(r'ؤ', 'و', text)
    text = re.sub(r'ئ', 'ي', text)

    # Normalize alef maqsura
    text = re.sub(r'ى', 'ي', text)

    # Normalize teh marbuta
    text = re.sub(r'ة', 'ه', text)

    # Remove tatweel (kashida)
    text = re.sub(r'ـ+', '', text)

    # Remove URLs (common in phishing emails)
    text = re.sub(r'https?://\S+', '[URL]', text)

    # Remove email addresses
    text = re.sub(r'\S+@\S+\.\S+', '[EMAIL]', text)

    # Normalize whitespace
    text = re.sub(r'\s+', ' ', text).strip()

    return text


# ============================================================
# Data Loading — Combine all datasets
# ============================================================
def load_kaggle_dataset_1(datasets_dir: str) -> list:
    """
    Load 'Arabic Phishing and Legitimate emails - Samples' (1250 samples)
    Columns: ت, محتوى الإيميل, نوع الإيميل
    Labels: 'Phish Email - N' or 'Legit Email - N'
    """
    samples_dir = os.path.join(datasets_dir, 'Arabic Phishing and Legitimate emails - Samples')
    csv_path = os.path.join(samples_dir, 'Arabic Phishing and Legitimate emails - Fully Dataset.csv')

    if not os.path.exists(csv_path):
        logger.warning(f"Dataset 1 not found: {csv_path}")
        return []

    df = pd.read_csv(csv_path, encoding='utf-8-sig', on_bad_lines='skip')
    data = []

    text_col = 'محتوى الإيميل'
    label_col = 'نوع الإيميل'

    if text_col not in df.columns or label_col not in df.columns:
        logger.warning(f"Expected columns not found. Got: {list(df.columns)}")
        return []

    for _, row in df.iterrows():
        text = str(row[text_col]).strip()
        label_raw = str(row[label_col]).strip().lower()

        if not text or text == 'nan' or len(text) < 10:
            continue

        # Parse label: 'phish email - N' → 1, 'legit/legal email - N' → 0
        if 'phish' in label_raw:
            label = 1
        elif 'legit' in label_raw or 'legal' in label_raw:
            label = 0
        else:
            continue

        data.append({'text': preprocess_arabic(text), 'label': label, 'source': 'kaggle_1250'})

    logger.info(f"Dataset 1: Loaded {len(data)} samples (phishing: {sum(1 for d in data if d['label']==1)}, safe: {sum(1 for d in data if d['label']==0)})")
    return data


def load_kaggle_apec(datasets_dir: str) -> list:
    """
    Load APEC English/Arabic Phishing Email Corpus (300 samples)
    Two files: legit-bilingual.csv and phishing-bilingual.csv
    NOTE: In legit file, Arabic/English columns are SWAPPED
    """
    apec_dir = os.path.join(datasets_dir, 'EnglishArabic Phishing Email Corpus')
    data = []

    # Legit emails (150)
    legit_path = os.path.join(apec_dir, 'legit-bilingual.csv')
    if os.path.exists(legit_path):
        df = pd.read_csv(legit_path, encoding='utf-8-sig', on_bad_lines='skip')
        # NOTE: Columns are SWAPPED — 'Arabic Text' actually has English, 'English Text' has Arabic
        ar_col = 'English Text'  # This actually contains Arabic text!
        if ar_col in df.columns:
            for _, row in df.iterrows():
                text = str(row[ar_col]).strip()
                if text and text != 'nan' and len(text) > 10:
                    data.append({'text': preprocess_arabic(text), 'label': 0, 'source': 'apec_legit'})
        logger.info(f"APEC legit: {len(data)} samples")

    # Phishing emails (150)
    phish_path = os.path.join(apec_dir, 'phishing-bilingual.csv')
    phish_count = 0
    if os.path.exists(phish_path):
        df = pd.read_csv(phish_path, encoding='utf-8-sig', on_bad_lines='skip')
        ar_col = 'Arabic Text'
        if ar_col in df.columns:
            for _, row in df.iterrows():
                text = str(row[ar_col]).strip()
                if text and text != 'nan' and len(text) > 10:
                    data.append({'text': preprocess_arabic(text), 'label': 1, 'source': 'apec_phishing'})
                    phish_count += 1
        logger.info(f"APEC phishing: {phish_count} samples")

    logger.info(f"APEC Total: {len(data)} samples")
    return data


def load_all_data(datasets_dir: str) -> pd.DataFrame:
    """Load and combine all datasets, removing duplicates"""
    all_data = []

    # 1. Kaggle 1250 samples (primary)
    all_data.extend(load_kaggle_dataset_1(datasets_dir))

    # 2. APEC 300 samples (supplementary)
    all_data.extend(load_kaggle_apec(datasets_dir))

    df = pd.DataFrame(all_data)

    # Remove duplicates based on text similarity (exact match after preprocessing)
    original_len = len(df)
    df = df.drop_duplicates(subset=['text'], keep='first')
    logger.info(f"Removed {original_len - len(df)} duplicates")

    # Remove very short texts
    df = df[df['text'].str.len() >= 20]

    # Final stats
    phishing_count = (df['label'] == 1).sum()
    safe_count = (df['label'] == 0).sum()
    logger.info(f"\n{'='*60}")
    logger.info(f"COMBINED DATASET STATS:")
    logger.info(f"  Total: {len(df)} samples")
    logger.info(f"  Phishing: {phishing_count} ({phishing_count/len(df)*100:.1f}%)")
    logger.info(f"  Safe: {safe_count} ({safe_count/len(df)*100:.1f}%)")
    logger.info(f"  Sources: {dict(df['source'].value_counts())}")
    logger.info(f"{'='*60}\n")

    return df


# ============================================================
# Training Pipeline
# ============================================================
def prepare_dataset(texts, labels, tokenizer, max_length=256):
    """Tokenize and prepare dataset for training"""
    encodings = tokenizer(
        texts,
        truncation=True,
        padding='max_length',
        max_length=max_length,
        return_tensors='pt'
    )
    dataset = Dataset.from_dict({
        'input_ids': encodings['input_ids'],
        'attention_mask': encodings['attention_mask'],
        'labels': labels
    })
    return dataset


def compute_metrics(pred):
    """Compute accuracy, F1, precision, recall"""
    labels = pred.label_ids
    preds = np.argmax(pred.predictions, axis=1)
    acc = accuracy_score(labels, preds)
    f1 = f1_score(labels, preds, average='binary')
    return {'accuracy': acc, 'f1': f1}


class WeightedTrainer(Trainer):
    """Custom Trainer with class weight balancing for imbalanced data"""

    def __init__(self, class_weights=None, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.class_weights = class_weights

    def compute_loss(self, model, inputs, return_outputs=False, **kwargs):
        labels = inputs.pop("labels")
        outputs = model(**inputs)
        logits = outputs.logits

        if self.class_weights is not None:
            weight = torch.tensor(self.class_weights, dtype=torch.float32).to(logits.device)
            loss_fct = torch.nn.CrossEntropyLoss(weight=weight)
        else:
            loss_fct = torch.nn.CrossEntropyLoss()

        loss = loss_fct(logits.view(-1, 2), labels.view(-1))
        return (loss, outputs) if return_outputs else loss


def main():
    parser = argparse.ArgumentParser(description='Fine-tune AraBERTv2 for Arabic phishing detection (Production)')
    parser.add_argument('--model_name', type=str, default='aubmindlab/bert-base-arabertv2',
                        help='Base model to fine-tune')
    parser.add_argument('--epochs', type=int, default=5,
                        help='Number of training epochs (default: 5, experts recommend 3-5)')
    parser.add_argument('--batch_size', type=int, default=16,
                        help='Training batch size (default: 16)')
    parser.add_argument('--lr', type=float, default=2e-5,
                        help='Learning rate (default: 2e-5, expert recommended range: 2e-5 to 5e-5)')
    parser.add_argument('--max_length', type=int, default=256,
                        help='Max token length (default: 256)')
    parser.add_argument('--output_dir', type=str, default=None,
                        help='Output directory for the model')
    parser.add_argument('--datasets_dir', type=str, default=None,
                        help='Directory containing Arabic datasets')
    args = parser.parse_args()

    # Set directories
    if args.output_dir is None:
        args.output_dir = OUTPUT_DIR
    if args.datasets_dir is None:
        args.datasets_dir = DATASETS_DIR

    os.makedirs(args.output_dir, exist_ok=True)

    logger.info(f"{'='*60}")
    logger.info(f"Arabic Phishing Detector — Production Fine-tuning")
    logger.info(f"{'='*60}")
    logger.info(f"Base model: {args.model_name}")
    logger.info(f"Output: {args.output_dir}")
    logger.info(f"Datasets: {args.datasets_dir}")
    logger.info(f"Hyperparameters: epochs={args.epochs}, batch_size={args.batch_size}, lr={args.lr}")
    logger.info(f"Device: {'CUDA' if torch.cuda.is_available() else 'CPU'}")

    # ── Load all data ──
    df = load_all_data(args.datasets_dir)

    if len(df) < 50:
        logger.error("Not enough data to train! Need at least 50 samples.")
        sys.exit(1)

    # ── Stratified Split: 70% train, 15% val, 15% test ──
    train_df, temp_df = train_test_split(
        df, test_size=0.3, random_state=42, stratify=df['label']
    )
    val_df, test_df = train_test_split(
        temp_df, test_size=0.5, random_state=42, stratify=temp_df['label']
    )

    logger.info(f"Train: {len(train_df)} | Val: {len(val_df)} | Test: {len(test_df)}")
    logger.info(f"Train phishing: {(train_df['label']==1).sum()} | Train safe: {(train_df['label']==0).sum()}")

    # ── Calculate class weights for imbalanced data ──
    n_safe = (train_df['label'] == 0).sum()
    n_phish = (train_df['label'] == 1).sum()
    total = n_safe + n_phish
    class_weights = [total / (2 * n_safe), total / (2 * n_phish)]
    logger.info(f"Class weights: Safe={class_weights[0]:.3f}, Phishing={class_weights[1]:.3f}")

    # ── Load tokenizer and model ──
    logger.info(f"Loading tokenizer and model: {args.model_name}")
    tokenizer = AutoTokenizer.from_pretrained(args.model_name)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.model_name,
        num_labels=2,
        id2label={0: 'Safe', 1: 'Phishing'},
        label2id={'Safe': 0, 'Phishing': 1}
    )

    # ── Prepare datasets ──
    train_dataset = prepare_dataset(
        train_df['text'].tolist(), train_df['label'].tolist(),
        tokenizer, args.max_length
    )
    val_dataset = prepare_dataset(
        val_df['text'].tolist(), val_df['label'].tolist(),
        tokenizer, args.max_length
    )
    test_dataset = prepare_dataset(
        test_df['text'].tolist(), test_df['label'].tolist(),
        tokenizer, args.max_length
    )

    # ── Training arguments (expert-recommended) ──
    training_args = TrainingArguments(
        output_dir=os.path.join(args.output_dir, 'checkpoints'),
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size,
        warmup_ratio=0.1,                   # Expert: 10% warmup
        weight_decay=0.01,                   # Expert: regularization
        learning_rate=args.lr,
        logging_dir=os.path.join(args.output_dir, 'logs'),
        logging_steps=10,
        eval_strategy='epoch',
        save_strategy='epoch',
        load_best_model_at_end=True,
        metric_for_best_model='f1',          # F1 is better for imbalanced data
        greater_is_better=True,
        save_total_limit=2,
        fp16=torch.cuda.is_available(),      # Mixed precision on GPU
        report_to='none',
        dataloader_num_workers=0,            # Windows compatibility
    )

    # ── Trainer with class weights ──
    trainer = WeightedTrainer(
        class_weights=class_weights,
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        eval_dataset=val_dataset,
        compute_metrics=compute_metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=2)],
    )

    # ── Train ──
    logger.info("Starting training...")
    trainer.train()

    # ── Evaluate on validation set ──
    val_results = trainer.evaluate()
    logger.info(f"Validation results: {val_results}")

    # ── Evaluate on held-out test set ──
    logger.info("\n" + "="*60)
    logger.info("FINAL EVALUATION ON HELD-OUT TEST SET")
    logger.info("="*60)
    test_predictions = trainer.predict(test_dataset)
    test_preds = np.argmax(test_predictions.predictions, axis=1)
    test_labels = test_df['label'].values

    report = classification_report(
        test_labels, test_preds,
        target_names=['Safe', 'Phishing'],
        digits=4
    )
    logger.info(f"\n{report}")

    cm = confusion_matrix(test_labels, test_preds)
    logger.info(f"Confusion Matrix:\n{cm}")

    test_acc = accuracy_score(test_labels, test_preds)
    test_f1 = f1_score(test_labels, test_preds, average='binary')
    logger.info(f"Test Accuracy: {test_acc:.4f}")
    logger.info(f"Test F1: {test_f1:.4f}")

    # ── Save the model ──
    logger.info(f"\nSaving model to {args.output_dir}")
    model.save_pretrained(args.output_dir)
    tokenizer.save_pretrained(args.output_dir)

    # ── Save training info ──
    info = {
        'base_model': args.model_name,
        'fine_tuning_type': 'AraBERTv2 fine-tuning (NOT training from scratch)',
        'epochs': args.epochs,
        'batch_size': args.batch_size,
        'learning_rate': args.lr,
        'max_length': args.max_length,
        'train_samples': len(train_df),
        'val_samples': len(val_df),
        'test_samples': len(test_df),
        'total_samples': len(df),
        'class_weights': class_weights,
        'val_results': val_results,
        'test_accuracy': test_acc,
        'test_f1': test_f1,
        'test_classification_report': report,
        'labels': {0: 'Safe', 1: 'Phishing'},
        'preprocessing': 'AraBERT normalization (diacritics, hamza, alef, tatweel)',
        'data_sources': dict(df['source'].value_counts()),
    }
    with open(os.path.join(args.output_dir, 'training_info.json'), 'w', encoding='utf-8') as f:
        json.dump(info, f, ensure_ascii=False, indent=2, default=str)

    logger.info(f"\n{'='*60}")
    logger.info(f"TRAINING COMPLETE!")
    logger.info(f"{'='*60}")
    logger.info(f"Model saved to: {args.output_dir}")
    logger.info(f"Test Accuracy: {test_acc:.4f}")
    logger.info(f"Test F1: {test_f1:.4f}")
    logger.info(f"Total training samples: {len(train_df)}")
    logger.info(f"\nThe TextAnalyzer will automatically detect and use this model on next startup.")


if __name__ == '__main__':
    main()
