"""
Download and cache all ML models required by Guardio Insight.

Run this once after cloning the project to ensure all models
are available locally for offline operation.

Usage:
    python scripts/download_models.py
"""
import os
import sys

def main():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ml_dir = os.path.join(base_dir, 'ml_models', 'text_detector')

    try:
        from transformers import AutoTokenizer, AutoModelForSequenceClassification
    except ImportError:
        print("ERROR: transformers not installed. Run: pip install transformers torch")
        sys.exit(1)

    models = {
        'bert_english': {
            'name': 'ealvaradob/bert-finetuned-phishing',
            'desc': 'English Phishing BERT (URLs, emails, SMS, websites)',
        },
        'xlm_roberta_arabic': {
            'name': 'joeddav/xlm-roberta-large-xnli',
            'desc': 'Arabic Zero-Shot XLM-RoBERTa',
        },
    }

    for folder, info in models.items():
        dst = os.path.join(ml_dir, folder)
        if os.path.exists(dst) and len(os.listdir(dst)) > 2:
            print(f"[SKIP] {info['desc']} already exists at {dst}")
            continue

        print(f"[DOWNLOAD] {info['desc']} ({info['name']})...")
        os.makedirs(dst, exist_ok=True)
        tok = AutoTokenizer.from_pretrained(info['name'])
        model = AutoModelForSequenceClassification.from_pretrained(info['name'])
        tok.save_pretrained(dst)
        model.save_pretrained(dst)
        print(f"[SAVED] {dst} ({len(os.listdir(dst))} files)")

    print("\nAll models ready!")


if __name__ == '__main__':
    main()
