"""
Guardio Insight — Download Large ML Models
Downloads BERT models (~1.8 GB) from Google Drive and extracts them.

Usage:
    backend\\venv\\Scripts\\python.exe download_models.py

Requirements:
    pip install gdown  (already in requirements.txt)
"""

import os
import sys
import zipfile
import shutil

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))

# ============================================
# Google Drive link — UPDATE THIS after upload
# ============================================
GDRIVE_FILE_ID = "1fz6XazEJntXRikTckADSEogt0x2NIeaU"
GDRIVE_URL = f"https://drive.google.com/uc?id={GDRIVE_FILE_ID}"
ZIP_FILENAME = "guardio_models.zip"

# Expected files after extraction (relative to project root)
EXPECTED_FILES = [
    os.path.join("backend", "ml_models", "arabic_detector", "model.safetensors"),
    os.path.join("backend", "ml_models", "text_detector", "bert_english", "model.safetensors"),
]


def check_already_installed():
    """Check if models are already in place."""
    all_exist = all(
        os.path.exists(os.path.join(PROJECT_ROOT, f)) for f in EXPECTED_FILES
    )
    return all_exist


def download_from_gdrive(output_path):
    """Download file from Google Drive using gdown."""
    try:
        import gdown
    except ImportError:
        print("[ERROR] 'gdown' is not installed.")
        print("  Install it with: pip install gdown")
        print("  Or: backend\\venv\\Scripts\\pip.exe install gdown")
        sys.exit(1)

    if GDRIVE_FILE_ID == "PASTE_FILE_ID_HERE":
        print("[ERROR] Google Drive link has not been configured yet.")
        print("  Please contact the project maintainer for the model files.")
        print("  Or download manually from the project documentation.")
        sys.exit(1)

    print(f"[DOWNLOAD] Downloading models from Google Drive...")
    print(f"  URL: {GDRIVE_URL}")
    print(f"  This may take a few minutes (~1.8 GB)...")
    print()

    gdown.download(GDRIVE_URL, output_path, quiet=False)

    if not os.path.exists(output_path):
        print("[ERROR] Download failed. Please try again or download manually.")
        sys.exit(1)

    size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f"[OK] Downloaded: {size_mb:.2f} MB")


def extract_models(zip_path):
    """Extract zip to project root, preserving directory structure."""
    print(f"[EXTRACT] Extracting models...")

    with zipfile.ZipFile(zip_path, 'r') as zf:
        members = zf.namelist()
        print(f"  Found {len(members)} files in archive")

        for member in members:
            dest_path = os.path.join(PROJECT_ROOT, member)
            dest_dir = os.path.dirname(dest_path)

            # Create directories if needed
            os.makedirs(dest_dir, exist_ok=True)

            # Extract
            print(f"  Extracting: {member}")
            with zf.open(member) as src, open(dest_path, 'wb') as dst:
                shutil.copyfileobj(src, dst)

    print(f"[OK] Extraction complete")


def verify_installation():
    """Verify all expected files are in place."""
    print("[VERIFY] Checking installed models...")
    all_ok = True
    for rel_path in EXPECTED_FILES:
        full_path = os.path.join(PROJECT_ROOT, rel_path)
        if os.path.exists(full_path):
            size_mb = os.path.getsize(full_path) / (1024 * 1024)
            print(f"  OK  {rel_path} ({size_mb:.2f} MB)")
        else:
            print(f"  FAIL  {rel_path} — MISSING!")
            all_ok = False
    return all_ok


def main():
    print()
    print("=" * 55)
    print("  Guardio Insight — Model Downloader")
    print("=" * 55)
    print()

    # Check if already installed
    if check_already_installed():
        print("[INFO] All models are already installed!")
        print()
        if verify_installation():
            print("[OK] Ready to use. No download needed.")
        return

    zip_path = os.path.join(PROJECT_ROOT, ZIP_FILENAME)

    # Check if zip already exists locally (manual download)
    if os.path.exists(zip_path):
        size_mb = os.path.getsize(zip_path) / (1024 * 1024)
        print(f"[INFO] Found local {ZIP_FILENAME} ({size_mb:.2f} MB)")
        print("  Skipping download — using local file.")
    else:
        # Download from Google Drive
        download_from_gdrive(zip_path)

    # Extract
    extract_models(zip_path)
    print()

    # Verify
    if verify_installation():
        print()
        print("=" * 55)
        print("  OK All models installed successfully!")
        print("=" * 55)
        print()

        # Clean up zip
        print(f"[CLEAN] Removing {ZIP_FILENAME}...")
        os.remove(zip_path)
        print("[OK] Done! You can now run the application.")
    else:
        print()
        print("[ERROR] Some files are missing after extraction.")
        print("  Please try again or extract manually.")
        sys.exit(1)


if __name__ == "__main__":
    main()
