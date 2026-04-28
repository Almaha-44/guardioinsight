"""
تحميل المصادر الأصلية من الإنترنت — Guardio Insight
=====================================================

✅ يُحمَّل تلقائياً:
  - pirocheto/phishing-url dataset         (HuggingFace)
  - ealvaradob/bert-finetuned-phishing      (HuggingFace)
  - aubmindlab/bert-base-arabertv2          (HuggingFace)

⚠️  يحتاج تحميل يدوي (Kaggle):
  - Arabic Phishing 1250 dataset
  - APEC English/Arabic Phishing Corpus

الاستخدام:
  python original_sources/download_all.py
"""
import os, io, sys
import requests

ROOT = os.path.dirname(os.path.abspath(__file__))
D    = os.path.join(ROOT, 'datasets')
M    = os.path.join(ROOT, 'models')

HF_BASE = "https://huggingface.co"


def sep(n, title):
    print(f"\n{'='*60}")
    print(f"  {n}. {title}")
    print('='*60)


def download_file(url, dest_path):
    """تحميل ملف من الإنترنت مع عرض التقدم"""
    if os.path.exists(dest_path):
        sz = os.path.getsize(dest_path) / 1024 / 1024
        print(f"   ✅ {os.path.basename(dest_path)} ({sz:.1f} MB)")
        return True

    fname = os.path.basename(dest_path)
    print(f"   ⏳ {fname}...", end='', flush=True)
    try:
        r = requests.get(url, stream=True, timeout=300,
                         headers={"User-Agent": "python-requests"})
        r.raise_for_status()

        total = int(r.headers.get('content-length', 0))
        downloaded = 0
        with open(dest_path, 'wb') as f:
            for chunk in r.iter_content(chunk_size=8192*32):
                f.write(chunk)
                downloaded += len(chunk)
                if total > 0:
                    pct = downloaded * 100 / total
                    mb  = downloaded / 1024 / 1024
                    print(f"\r   ⏳ {fname}... {mb:.0f}/{total/1024/1024:.0f} MB ({pct:.0f}%)",
                          end='', flush=True)

        sz = os.path.getsize(dest_path) / 1024 / 1024
        print(f"\r   ✅ {fname} ({sz:.1f} MB)                    ")
        return True
    except Exception as e:
        print(f"\r   ❌ {fname}: {e}                    ")
        if os.path.exists(dest_path):
            os.remove(dest_path)
        return False


# ════════════════════════════════════════════════════════════
# DATASET 1 — pirocheto/phishing-url  (HuggingFace)
# ════════════════════════════════════════════════════════════
def dataset_pirocheto():
    sep(1, "pirocheto/phishing-url — URL Dataset")
    print("   https://huggingface.co/datasets/pirocheto/phishing-url")

    dest_dir = os.path.join(D, 'pirocheto_phishing_url')
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, 'pirocheto_phishing_url.csv')

    if os.path.exists(dest):
        import pandas as pd
        df = pd.read_csv(dest)
        print(f"   ✅ موجود — {len(df):,} عيّنة | {len(df.columns)-2} خاصية")
        return

    url = f"{HF_BASE}/datasets/pirocheto/phishing-url/resolve/main/data/train.parquet"
    parquet_path = dest + '.parquet'
    if download_file(url, parquet_path):
        try:
            import pyarrow.parquet as pq
            import pandas as pd
            print("   ⏳ تحويل parquet → CSV...")
            df = pq.read_table(parquet_path).to_pandas()
            df.to_csv(dest, index=False)
            os.remove(parquet_path)
            print(f"   ✅ {len(df):,} عيّنة | {len(df.columns)-2} خاصية")
        except ImportError:
            print("   ❌ pip install pyarrow")


# ════════════════════════════════════════════════════════════
# DATASET 2 — Arabic Phishing 1250  (Kaggle — يدوي)
# ════════════════════════════════════════════════════════════
def dataset_arabic1250():
    sep(2, "Arabic Phishing & Legitimate Emails — 1,250 عيّنة")
    print("   https://www.kaggle.com/datasets/rianshalyozbaky/arabic-phishing-and-legitimate-emails-samples")

    dest_dir = os.path.join(D, 'arabic_phishing_1250')
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, 'arabic_phishing_1250.csv')

    if os.path.exists(dest):
        import pandas as pd
        df = pd.read_csv(dest, encoding='utf-8-sig', on_bad_lines='skip')
        print(f"   ✅ موجود — {len(df)} عيّنة")
    else:
        print("   ⚠️  يحتاج تحميل يدوي من Kaggle (راجع README.md)")


# ════════════════════════════════════════════════════════════
# DATASET 3 — APEC Bilingual 300  (Kaggle — يدوي)
# ════════════════════════════════════════════════════════════
def dataset_apec():
    sep(3, "APEC English/Arabic Phishing Corpus — 300 عيّنة")
    print("   https://www.kaggle.com/datasets/saidasalloum/englisharabic-phishing-email-corpus")

    dest_dir = os.path.join(D, 'apec_bilingual_300')
    os.makedirs(dest_dir, exist_ok=True)

    import pandas as pd
    all_exist = True
    for fname in ['legit-bilingual.csv', 'phishing-bilingual.csv']:
        p = os.path.join(dest_dir, fname)
        if os.path.exists(p):
            df = pd.read_csv(p, encoding='utf-8-sig', on_bad_lines='skip')
            print(f"   ✅ {fname} — {len(df)} عيّنة")
        else:
            print(f"   ⚠️  {fname} غير موجود — يحتاج تحميل يدوي (راجع README.md)")
            all_exist = False


# ════════════════════════════════════════════════════════════
# MODEL 1 — ealvaradob/bert-finetuned-phishing  (HuggingFace)
#
# الملفات الفعلية على HuggingFace (تم التحقق من API):
#   config.json, pytorch_model.bin, special_tokens_map.json,
#   tokenizer.json, tokenizer_config.json, training_args.bin, vocab.txt
# ════════════════════════════════════════════════════════════
BERT_EN_REPO = "ealvaradob/bert-finetuned-phishing"
BERT_EN_FILES = [
    "config.json",
    "pytorch_model.bin",          # 1.3 GB — الملف الرئيسي
    "special_tokens_map.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "training_args.bin",
    "vocab.txt",
]

def model_bert_english():
    sep(4, "ealvaradob/bert-finetuned-phishing — BERT-Large English")
    print(f"   {HF_BASE}/{BERT_EN_REPO}")
    print("   BERT-Large | 336M parameter | Accuracy 97.17% | ~1.3 GB")

    dest = os.path.join(M, 'bert_english')
    os.makedirs(dest, exist_ok=True)

    for fname in BERT_EN_FILES:
        url  = f"{HF_BASE}/{BERT_EN_REPO}/resolve/main/{fname}"
        path = os.path.join(dest, fname)
        download_file(url, path)


# ════════════════════════════════════════════════════════════
# MODEL 2 — aubmindlab/bert-base-arabertv2  (HuggingFace)
#
# الملفات الفعلية على HuggingFace (تم التحقق من API):
#   config.json, model.safetensors, special_tokens_map.json,
#   tokenizer.json, tokenizer_config.json, vocab.txt
# ════════════════════════════════════════════════════════════
ARABERT_REPO = "aubmindlab/bert-base-arabertv2"
ARABERT_FILES = [
    "config.json",
    "model.safetensors",          # ~515 MB — الملف الرئيسي
    "special_tokens_map.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "vocab.txt",
]

def model_arabert_base():
    sep(5, "aubmindlab/bert-base-arabertv2 — AraBERTv2")
    print(f"   {HF_BASE}/{ARABERT_REPO}")
    print("   BERT-Base Arabic | 135M parameter | AUB Mind Lab | ~500 MB")

    dest = os.path.join(M, 'arabert_v2_base')
    os.makedirs(dest, exist_ok=True)

    for fname in ARABERT_FILES:
        url  = f"{HF_BASE}/{ARABERT_REPO}/resolve/main/{fname}"
        path = os.path.join(dest, fname)
        download_file(url, path)


# ════════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("Guardio Insight — Original Sources Download")
    print('='*60)

    dataset_pirocheto()
    dataset_arabic1250()
    dataset_apec()
    model_bert_english()
    model_arabert_base()

    print(f"\n{'='*60}")
    print("النتيجة:")
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in sorted(dirs)
                   if d not in ['__pycache__', '.git', '.cache']]
        level  = root.replace(ROOT, '').count(os.sep)
        indent = '   ' * level
        real_files = [f for f in files if not f.startswith('.')]
        if level == 0:
            continue
        total_mb = sum(os.path.getsize(os.path.join(root, f))
                       for f in real_files) / 1024 / 1024
        status = '✅' if real_files else '⚠️ '
        print(f"{indent}{status} {os.path.basename(root)}/  "
              f"({len(real_files)} ملف, {total_mb:.1f} MB)")
    print('='*60)
