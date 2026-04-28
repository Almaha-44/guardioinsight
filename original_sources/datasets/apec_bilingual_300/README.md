# مجموعة رسائل التصيّد الثنائية اللغة (APEC)

| الحقل | القيمة |
|-------|--------|
| **المصدر** | [Kaggle — Saida Salloum](https://www.kaggle.com/datasets/saidasalloum/englisharabic-phishing-email-corpus) |
| **الاستخدام** | تخصيص AraBERTv2 (مع داتاسيت arabic_phishing_1250) = إجمالي 1,550 عيّنة |
| **العيّنات** | 300 (150 تصيّد + 150 شرعي) |
| **الملفات** | `legit-bilingual.csv` + `phishing-bilingual.csv` |
| **اللغة** | ثنائية اللغة (عربي + إنجليزي) |
| **ملف التدريب** | `backend/ml_models/training/fine_tune_arabert_phishing.py` |
