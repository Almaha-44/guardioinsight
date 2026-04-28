# المصادر الأصلية — Guardio Insight

## نظرة عامة

يُوثّق هذا المجلد مصادر البيانات والنماذج المُدرَّبة مسبقاً المُستخدمة كأساس لخط أنابيب الكشف في Guardio Insight. كل مصدر مُوثَّق بمعلومات المنشأ والترخيص والدور في النظام.

---

## مجموعات البيانات

### 1. داتاسيت روابط التصيّد

| الحقل | القيمة |
|-------|--------|
| **الاسم** | pirocheto/phishing-url |
| **المصدر** | [HuggingFace Datasets](https://huggingface.co/datasets/pirocheto/phishing-url) |
| **العيّنات** | 7,658 (3,829 شرعي + 3,829 تصيّد) — متوازنة 50/50 |
| **الخصائص** | 87 (بنية URL + محتوى HTML + WHOIS + DNS) |
| **الدور** | بيانات تدريب مُصنِّف XGBoost لكشف روابط التصيّد |
| **الترخيص** | CC-BY-4.0 |
| **التحميل** | تلقائي عبر `download_all.py` |

---

### 2. رسائل التصيّد والرسائل الشرعية العربية

| الحقل | القيمة |
|-------|--------|
| **الاسم** | Arabic Phishing and Legitimate Emails - Samples |
| **المؤلف** | Rian Shalyozbaky |
| **المصدر** | [Kaggle](https://www.kaggle.com/datasets/rianshalyozbaky/arabic-phishing-and-legitimate-emails-samples) |
| **العيّنات** | 1,250 (250 تصيّد + 1,000 شرعي) |
| **اللغة** | العربية |
| **الدور** | بيانات التخصيص الأساسية لنموذج AraBERTv2 |
| **الترخيص** | CC BY 4.0 |

---

### 3. مجموعة رسائل التصيّد الثنائية اللغة (APEC)

| الحقل | القيمة |
|-------|--------|
| **الاسم** | EnglishArabic Phishing Email Corpus |
| **المؤلف** | Saida Salloum |
| **المصدر** | [Kaggle](https://www.kaggle.com/datasets/saidasalloum/englisharabic-phishing-email-corpus) |
| **العيّنات** | 300 (150 تصيّد + 150 شرعي) |
| **اللغة** | ثنائية اللغة (عربي + إنجليزي) |
| **الدور** | بيانات تخصيص تكميلية لـ AraBERTv2 (مع الداتاسيت رقم 2 = 1,550 عيّنة إجمالاً) |
| **الترخيص** | CC0: ملكية عامة |

---

## النماذج المُدرَّبة مسبقاً

### 4. BERT المُخصَّص للتصيّد (الإنجليزية)

| الحقل | القيمة |
|-------|--------|
| **الاسم** | ealvaradob/bert-finetuned-phishing |
| **المصدر** | [HuggingFace](https://huggingface.co/ealvaradob/bert-finetuned-phishing) |
| **المعمارية الأساسية** | `google-bert/bert-large-uncased` |
| **المعاملات** | 336M |
| **الأداء** | الدقة 97.17% · الضبط 96.58% · الاستدعاء 96.70% |
| **الحجم** | ~1.3 GB |
| **الدور** | كشف التصيّد في النصوص الإنجليزية عبر `text_analyzer.py` |
| **الترخيص** | Apache 2.0 |

---

### 5. AraBERTv2 Base (العربية)

| الحقل | القيمة |
|-------|--------|
| **الاسم** | aubmindlab/bert-base-arabertv2 |
| **المصدر** | [HuggingFace](https://huggingface.co/aubmindlab/bert-base-arabertv2) |
| **المطوِّر** | AUB Mind Lab (الجامعة الأمريكية في بيروت) |
| **المعاملات** | 135M |
| **بيانات التدريب المسبق** | ويكيبيديا العربية + OSCAR العربية + 1.5 مليار مجموعة عربية |
| **الحجم** | ~500 MB |
| **الدور** | النموذج الأساسي، تم تخصيصه على 1,550 عيّنة تصيّد عربية لـ `arabic_detector` |
| **الترخيص** | Apache 2.0 |

---

## هيكل المجلد

```
original_sources/
├── download_all.py                     # سكربت التحميل التلقائي
├── README.md                           # هذا الملف
├── datasets/
│   ├── pirocheto_phishing_url/         # HuggingFace (تلقائي)
│   ├── arabic_phishing_1250/           # مصدر Kaggle
│   └── apec_bilingual_300/             # مصدر Kaggle
└── models/                             # أوزان النماذج المُحمَّلة
    ├── bert_english/                   # HuggingFace (تلقائي)
    └── arabert_v2_base/                # HuggingFace (تلقائي)
```

## ملخص المصادر

| # | المورد | المصدر | العيّنات/الحجم | الترخيص |
|---|--------|--------|---------------|---------|
| 1 | pirocheto/phishing-url | HuggingFace | 7,658 عيّنة | CC-BY-4.0 |
| 2 | رسائل التصيّد العربية | Kaggle | 1,250 عيّنة | CC BY 4.0 |
| 3 | مجموعة APEC ثنائية اللغة | Kaggle | 300 عيّنة | CC0 |
| 4 | bert-finetuned-phishing | HuggingFace | 1.3 GB | Apache 2.0 |
| 5 | bert-base-arabertv2 | HuggingFace | 500 MB | Apache 2.0 |
