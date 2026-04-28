# داتاسيت نصوص التصيّد العربية

## نظرة عامة

يحتوي هذا المجلد على داتاسيت بريد إلكتروني عربي وثنائي اللغة (عربي/إنجليزي) مُنسَّقة ومُصنَّفة، تُستخدم لتخصيص نموذج AraBERTv2 لكشف التصيّد. إجمالي العيّنات المُجمَّعة: 1,550 عيّنة للتدريب.

## مجموعات البيانات

### 1. رسائل التصيّد والرسائل الشرعية العربية

| الحقل | القيمة |
|-------|--------|
| **المصدر** | [Kaggle — Rian Shalyozbaky](https://www.kaggle.com/datasets/rianshalyozbaky/arabic-phishing-and-legitimate-emails-samples) |
| **العيّنات** | 1,250 (250 تصيّد + 1,000 شرعي) |
| **اللغة** | العربية |
| **الصيغة** | CSV (أعمدة: فهرس، محتوى الإيميل، نوع الإيميل) |
| **الترخيص** | CC BY 4.0 |

**الموقع:**
```
Arabic Phishing and Legitimate emails - Samples/
└── Arabic Phishing and Legitimate emails - Fully Dataset.csv
```

### 2. مجموعة رسائل التصيّد الثنائية اللغة (APEC)

| الحقل | القيمة |
|-------|--------|
| **المصدر** | [Kaggle — Saida Salloum](https://www.kaggle.com/datasets/saidasalloum/englisharabic-phishing-email-corpus) |
| **العيّنات** | 300 (150 تصيّد + 150 شرعي) |
| **اللغة** | ثنائية اللغة (عربي + إنجليزي) |
| **الصيغة** | ملفان CSV منفصلان (تصيّد وشرعي) |
| **الترخيص** | CC0: ملكية عامة |

**الموقع:**
```
EnglishArabic Phishing Email Corpus/
├── legit-bilingual.csv        # 150 بريد شرعي
└── phishing-bilingual.csv     # 150 بريد تصيّد
```

## إحصائيات بيانات التدريب المُجمَّعة

| الفئة | العربية (1,250) | APEC (300) | المجموع |
|-------|----------------|------------|---------|
| تصيّد | 250 | 150 | **400** |
| شرعي | 1,000 | 150 | **1,150** |
| **المجموع** | **1,250** | **300** | **1,550** |

> **ملاحظة:** عدم التوازن بين الفئات (400 تصيّد مقابل 1,150 شرعي) يتم التعامل معه أثناء التخصيص عبر دالة خسارة مُوزَّنة وتقسيم طبقي.

## الاستخدام

خط أنابيب التخصيص يقرأ هذه الداتاسيت تلقائياً:

```bash
backend\venv\Scripts\python.exe backend/ml_models/training/fine_tune_arabert_phishing.py
```

## الاستشهاد الأكاديمي

في حال استخدام هذه الداتاسيت في عمل أكاديمي، يُرجى الإشارة للمؤلفين الأصليين:

```
Shalyozbaky, R. (2023). Arabic Phishing and Legitimate Emails - Samples. Kaggle.
Salloum, S. (2022). English/Arabic Phishing Email Corpus. Kaggle.
```
