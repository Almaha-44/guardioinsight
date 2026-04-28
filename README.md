<div align="center">

# 🛡️ Guardio Insight

### منصة ذكية لكشف التصيّد الاحتيالي

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.4-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

**حماية متقدمة من هجمات التصيّد الاحتيالي باستخدام الذكاء الاصطناعي**

[الإبلاغ عن مشكلة](https://github.com/Abdulmajeedfaisal/guardio-insight/issues) · [التواصل](mailto:abdulmajeed.faisal.abdo@gmail.com)

</div>

---

## 📑 المحتويات

- [نظرة عامة](#-نظرة-عامة)
- [المميزات](#-المميزات)
- [البنية التقنية](#-البنية-التقنية)
- [التقنيات المستخدمة](#-التقنيات-المستخدمة)
- [هيكل المشروع](#-هيكل-المشروع)
- [التشغيل](#-التشغيل)
- [واجهة API](#-واجهة-api)
- [نماذج الذكاء الاصطناعي](#-نماذج-الذكاء-الاصطناعي)
- [قاعدة البيانات](#-قاعدة-البيانات)
- [Docker](#-docker)
- [المساهمة](#-المساهمة)

---

## 🎯 نظرة عامة

### المشكلة
هجمات التصيّد الاحتيالي تُشكّل **أكثر من 80%** من الحوادث الأمنية المُبلَّغ عنها. الأدوات التقليدية القائمة على القوائم السوداء والتوقيعات الثابتة تفشل في كشف الهجمات الجديدة (Zero-Day Phishing) التي تتطور باستمرار.

### الحل
**Guardio Insight** منصة أمن سيبراني متكاملة تعتمد على الذكاء الاصطناعي لكشف التصيّد الاحتيالي عبر ثلاث قنوات:

| القناة | الوصف | النموذج | الدقة |
|--------|-------|---------|-------|
| 🔗 **تحليل الروابط** | فحص الروابط المشبوهة واستخراج 87 خاصية | XGBoost | 95.89% |
| 📧 **تحليل النصوص (إنجليزي)** | كشف التصيّد في الإيميلات والرسائل النصية | BERT-Large Fine-tuned | 97.17% |
| 📧 **تحليل النصوص (عربي)** | كشف التصيّد في النصوص العربية | AraBERTv2 Fine-tuned | 94.96% |
| 🌐 **مراقبة الشبكة** | رصد الأنماط الشاذة في حركة البيانات | K-Means + Isolation Forest (هجين) | آني |

---

## ✨ المميزات

### تحليل متعدد الأبعاد
- تحليل الروابط مع تحقق عبر مصادر خارجية (Google Safe Browsing، PhishTank)
- تحليل النصوص بالعربي والإنجليزي مع شرح أسباب التصنيف (Explainable AI)
- مراقبة الشبكة مع كشف هجين للأنماط الشاذة (K-Means + Isolation Forest)
- التقاط حزم حقيقي عبر Scapy مع ربط كل حزمة بالعملية المالكة (PID Mapping)

### واجهة مستخدم حديثة
- تصميم متجاوب (Mobile / Tablet / Desktop)
- وضع داكن مع تأثيرات Glassmorphism
- دعم كامل للغة العربية (RTL)
- رسوم بيانية تفاعلية باستخدام Recharts

### أمان متقدم
- مصادقة JWT مع Redis Blacklisting لتسجيل الخروج الآمن
- تقييد الطلبات (Rate Limiting) — 200 طلب/دقيقة
- تحقق من المدخلات وتنظيفها
- حماية OWASP 2025 (Security Headers، CSP، HSTS) في بيئة الإنتاج
- **حماية ضد تسميم البيانات (Data Poisoning Prevention):** نظام `ReportSecurityValidator` يستخدم Isolation Forest + التحقق الإحصائي + آلية الإجماع لتنقية تقارير المستخدمين قبل إعادة التدريب

### تحقق متعدد المصادر (Multi-Source Verification)
- نظام تصويت ذكي يجمع بين: نموذج XGBoost المحلي + PhishTank API + Google Safe Browsing API
- إذا أكّد أي مصدر موثوق (PhishTank/Google) أن الرابط تصيّد → **خطر مؤكد (99%)**
- إذا أكّد النموذج المحلي فقط → **مشبوه** (ثقة مخفّضة)

### لوحة إدارة
- إدارة المستخدمين والصلاحيات
- إحصائيات النظام والتحليلات مع رسوم بيانية
- إدارة القائمة السوداء (إضافة/حذف)
- مراجعة تقارير المستخدمين (قبول/رفض)
- إعادة تدريب يدوية بثلاثة أوضاع: `reports` / `dataset` / `incremental`
- سجل إصدارات النماذج مع إمكانية التراجع (Rollback)
- مراقبة انحراف النموذج (Data Drift)

### إعادة تدريب تلقائية (MLOps)
- جدولة أسبوعية لإعادة التدريب بناءً على تقارير المستخدمين المُعتمدة
- نظام مراقبة انحراف النموذج باستخدام **KS-test + PSI (Population Stability Index)**
- سجل إصدارات النماذج (Model Registry) مع نسخ احتياطي وتراجع فوري
- حماية ثلاثية الطبقات ضد تسميم البيانات: إحصائية → إجماع → Isolation Forest

---

## 🏗️ البنية التقنية

```
┌─────────────────────────────────────────────────────────────┐
│                        طبقة العميل                          │
│  ┌──────────┐  ┌──────────────┐  ┌─────────────────────┐   │
│  │ تطبيق ويب │  │  إضافة المتصفح │  │   مستهلكو REST API  │   │
│  │ (React)  │  │  (Chrome)    │  │                     │   │
│  └────┬─────┘  └──────┬───────┘  └──────────┬──────────┘   │
└───────┼───────────────┼─────────────────────┼───────────────┘
        └───────────────┴──────────┬──────────┘
                                   ▼
┌─────────────────────────────────────────────────────────────┐
│                  الخادم الخلفي (Flask REST API)              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ تحليل الروابط │  │ تحليل النصوص │  │ مراقبة الشبكة │      │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘      │
│         ▼                                                   │
│  ┌────────────────────────────────────┐                     │
│  │  تحقق متعدد المصادر (Voting)       │                     │
│  │  ML + PhishTank + Safe Browsing   │                     │
│  └────────────────────────────────────┘                     │
└─────────┼─────────────────┼─────────────────┼───────────────┘
          ▼                 ▼                 ▼
┌─────────────────────────────────────────────────────────────┐
│                     طبقة الذكاء الاصطناعي                    │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   XGBoost    │  │  BERT / Arab │  │ K-Means +    │      │
│  │   87 خاصية   │  │  BERT Models │  │ IsolationFor │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│  ┌──────────────────────────────────────────────────┐      │
│  │  حماية النماذج: Drift Monitor + Security Valid.  │      │
│  └──────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────┘
          ▼                                   ▼
┌──────────────────┐              ┌──────────────────┐
│   PostgreSQL     │              │     Redis        │
│   قاعدة البيانات  │              │  التخزين المؤقت   │
└──────────────────┘              └──────────────────┘
```

---

## 🔧 التقنيات المستخدمة

### الخادم الخلفي (Backend)

| التقنية | الإصدار | الاستخدام |
|---------|---------|-----------|
| Python | 3.8.10 | لغة البرمجة الأساسية |
| Flask | 3.0.0 | إطار العمل REST API |
| SQLAlchemy | 2.0.23 | ORM لقاعدة البيانات |
| Flask-Migrate | 4.0.5 | هجرات قاعدة البيانات |
| Flask-JWT-Extended | 4.6.0 | مصادقة JWT |
| Flask-Limiter | 3.5.0 | تقييد الطلبات |
| Flask-CORS | 4.0.0 | مشاركة الموارد عبر المصادر |
| PostgreSQL | 15 | قاعدة بيانات الإنتاج |
| SQLite | مُضمّن | قاعدة بيانات التطوير |
| Redis | 7 | تخزين مؤقت وتقييد طلبات |

### الذكاء الاصطناعي (AI/ML)

| التقنية | الإصدار | الاستخدام |
|---------|---------|-----------|
| PyTorch | 2.4.1 | إطار عمل التعلم العميق |
| Transformers (HuggingFace) | 4.46.3 | نماذج BERT |
| XGBoost | 2.0.3 | نموذج تصنيف الروابط |
| scikit-learn | 1.3.2 | K-Means ومعالجة البيانات |
| Scapy | 2.5.0 | تحليل حركة الشبكة |
| NumPy | 1.24.4 | حسابات المصفوفات |
| Pandas | 2.0.3 | معالجة البيانات |

### الواجهة الأمامية (Frontend)

| التقنية | الإصدار | الاستخدام |
|---------|---------|-----------|
| React | 19.2.0 | مكتبة واجهة المستخدم |
| Vite | 7.2.4 | أداة البناء |
| TypeScript | 5.9.3 | لغة البرمجة |
| Tailwind CSS | 4.1.18 | التنسيق |
| React Router | 7.12.0 | التوجيه |
| Recharts | 3.7.0 | الرسوم البيانية |
| Lucide React | 0.562.0 | الأيقونات |

---

## 📁 هيكل المشروع

```
guardio-insight/
├── backend/                        # الخادم الخلفي — Flask REST API
│   ├── api/
│   │   ├── routes/
│   │   │   ├── auth.py             # تسجيل الدخول والتسجيل
│   │   │   ├── url_analysis.py     # تحليل الروابط
│   │   │   ├── text_analysis.py    # تحليل النصوص
│   │   │   ├── network.py          # مراقبة الشبكة
│   │   │   ├── admin.py            # لوحة الإدارة
│   │   │   └── health.py           
│   │   └── middleware/             
│   ├── database/
│   │   └── models.py               # 7 جداول (User, URLAnalysis, ...)
│   ├── ml_models/                  # نماذج الذكاء الاصطناعي
│   │   ├── text_analyzer.py        # محلل النصوص (BERT + AraBERT)
│   │   ├── url_detector.py         # محلل الروابط (XGBoost)
│   │   ├── network_monitor.py      # مراقب الشبكة (Scapy + K-Means)
│   │   ├── drift_monitor.py        # مراقبة انحراف النموذج
│   │   ├── model_registry.py       # سجل إصدارات النماذج
│   │   ├── text_detector/
│   │   │   └── bert_english/       # نموذج BERT الإنجليزي 
│   │   ├── arabic_detector/        # نموذج AraBERTv2 العربي
│   │   ├── url_detector/           # نموذج XGBoost 
│   │   ├── network_monitor/        # نموذج K-Means 
│   │   └── training/              # سكربتات التدريب
│   │       ├── fine_tune_arabert_phishing.py  # تدريب النموذج العربي
│   │       ├── retrain_url_xgboost.py         # إعادة التدريب التلقائي
│   │       └── train_url_xgboost.py
│   ├── services/                   # خدمات التحقق الخارجية
│   │   ├── safe_browsing.py        # Google Safe Browsing API
│   │   ├── phishtank.py            # PhishTank API
│   │   └── multi_source_verifier.py # تحقق متعدد المصادر
│   ├── app.py                      # نقطة الدخول (Application Factory)
│   ├── config.py                   # إعدادات البيئات (dev/prod/test)
│   ├── manage.py                   # أوامر إدارة قاعدة البيانات
│   ├── scheduler.py                # جدولة إعادة التدريب
│   ├── security_validation.py      # التحقق الأمني
│   ├── requirements.txt            # متطلبات Python
│   ├── Dockerfile
│   └── .env.example                # نموذج ملف البيئة
│
├── frontend/                       # الواجهة الأمامية — React + Vite
│   ├── src/
│   │   ├── pages/
│   │   │   ├── Home.tsx            # الصفحة الرئيسية
│   │   │   ├── Analysis.tsx        # صفحة التحليل (URL + Text)
│   │   │   ├── NetworkMonitor.tsx   # مراقبة الشبكة
│   │   │   ├── History.tsx         # سجل التحليلات
│   │   │   ├── AdminDashboard.tsx   # لوحة الإدارة
│   │   │   └── Auth.tsx            # تسجيل الدخول / التسجيل
│   │   ├── components/
│   │   │   └── Layout.tsx          # التخطيط العام + التنقل
│   │   ├── services/
│   │   │   └── apiService.ts       # خدمة الاتصال بالـ API
│   │   ├── context/
│   │   │   └── AppContext.tsx       # سياق التطبيق
│   │   └── types.ts                
│   ├── package.json
│   └── vite.config.ts
│
├── browser-extension/              # إضافة متصفح Chrome
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   ├── popup.html
│   └── popup.js
│
├── datasets/                       # بيانات التدريب
│   ├── phiusiil_dataset.csv        # PhiUSIIL URL dataset
│   └── arabic_text/                # نصوص عربية (Kaggle)
│
├── original_sources/               # المصادر الأصلية
│   ├── download_all.py             # سكربت تحميل النماذج والداتاسيت
│   └── README.md
│
├── download_models.py              # تحميل نماذج BERT من Google Drive
├── docker-compose.yml              # PostgreSQL + Redis + Backend + Frontend
└── README.md                       
```

---

## 🚀 التشغيل

### المتطلبات

| المتطلب | الإصدار | ملاحظة |
|---------|---------|--------|
| Python | 3.8+ | مُجرَّب على 3.8.10 |
| Node.js | 18+ | مُجرَّب على v22.21.0 |
| Git | أي إصدار | لسحب المشروع |
| PostgreSQL | 15 | **اختياري** — يستخدم SQLite تلقائياً في بيئة التطوير |
| Redis | 7 | **اختياري** — يعمل بدونه في بيئة التطوير |

### 1. سحب المشروع

```bash
git clone https://github.com/Abdulmajeedfaisal/guardio-insight.git
cd guardio-insight
```

### 2. إعداد الخادم الخلفي (Backend)

#### الطريقة السريعة (Windows PowerShell):
```powershell
cd backend
.\setup.ps1
```

#### الطريقة اليدوية:
```bash
cd backend

# إنشاء البيئة الافتراضية
python -m venv venv              # أو: py -3.8 -m venv venv

# تفعيل البيئة
venv\Scripts\activate             # Windows
# source venv/bin/activate        # Linux/Mac

# تثبيت المتطلبات
pip install -r requirements.txt

# نسخ ملف البيئة وتعديل القيم
copy .env.example .env
```

### 3. تحميل نماذج BERT الكبيرة

النماذج الصغيرة (XGBoost، K-Means، إعدادات AraBERT) مُضمَّنة في المستودع وجاهزة.
نماذج BERT الكبيرة (~1.8 GB) تحتاج تحميل منفصل:

#### الطريقة 1: تلقائية (مُوصى بها)

```bash
# من جذر المشروع:
pip install gdown
backend\venv\Scripts\python.exe download_models.py
```

#### الطريقة 2: يدوية

1. حمّل الملف المضغوط من [Google Drive](https://drive.google.com/file/d/1fz6XazEJntXRikTckADSEogt0x2NIeaU/view?usp=sharing) (~1.7 GB)
2. فك الضغط في **جذر المشروع**، ستتوزع الملفات تلقائياً:

| الملف | الموقع |
|-------|--------|
| BERT English (1.28 GB) | `backend/ml_models/text_detector/bert_english/model.safetensors` |
| AraBERT (516 MB) | `backend/ml_models/arabic_detector/model.safetensors` |

### 4. تهيئة قاعدة البيانات

```bash
cd backend

# إنشاء الجداول
python manage.py init_db

# تطبيق الـ migrations (إذا كانت موجودة)
flask db upgrade

# إنشاء حساب المشرف (يحتاج ADMIN_PASSWORD في .env)
python manage.py create_admin

# إضافة نطاقات مشبوهة للقائمة السوداء
python manage.py seed_blacklist
```

> **ملاحظة:** المشروع يدعم Auto-Migration — عند تشغيل الخادم يتحقق تلقائياً من أعمدة الجداول ويضيف أي أعمدة جديدة.

### 5. إعداد الواجهة الأمامية (Frontend)

```bash
cd frontend
npm install
```

### 6. تشغيل التطبيق

```bash
# Terminal 1 — الخادم الخلفي
cd backend
flask run --port 5001
# أو استخدام سكربت التشغيل (Windows):
# .\run.ps1

# Terminal 2 — الواجهة الأمامية
cd frontend
npm run dev
```

افتح المتصفح على: **http://localhost:5173**

> **ملاحظة:** الواجهة الأمامية تتصل بالخادم على المنفذ `5001` افتراضياً (`apiService.ts`). تأكد من تشغيل الخادم على نفس المنفذ.

### 7. تشغيل إضافة المتصفح (Browser Extension)

الإضافة تعمل كـ Chrome Extension (Manifest V3) وتتصل بالخادم الخلفي تلقائياً.

**المتطلبات:** الخادم الخلفي يجب أن يعمل على `http://127.0.0.1:5000` (الخطوة 6).

```
1. افتح متصفح Chrome
2. اذهب إلى: chrome://extensions
3. فعّل "Developer mode" (وضع المطور) من أعلى اليمين
4. اضغط "Load unpacked" (تحميل غير مُحزَّم)
5. اختر مجلد: browser-extension/
```

**الاستخدام:**
- **تلقائي:** عند زيارة أي موقع، تفحص الإضافة الرابط تلقائياً وتعرض النتيجة على الأيقونة (✓ أخضر = آمن، ⚠ أصفر = مشبوه، ✗ أحمر = تصيّد)
- **يدوي:** اضغط على أيقونة الإضافة ثم "🔍 Check This Website"
- **تحذير تلقائي:** إذا اكتُشف موقع تصيّد، يظهر بانر تحذيري أحمر في أعلى الصفحة
- **حماية النماذج:** تمنع إرسال كلمات المرور وبيانات البطاقات في مواقع التصيّد
- **الإعدادات:** يمكن تغيير عنوان الخادم وتفعيل/تعطيل الفحص التلقائي من ⚙️ Settings

> **ملاحظة:** يمكن تغيير عنوان API الخادم من إعدادات الإضافة في حال استخدام خادم بعيد بدلاً من localhost.

---

## 📡 واجهة API

الخادم يعمل على `http://localhost:5000`

### المصادقة

| الطريقة | المسار | الوصف |
|---------|--------|-------|
| `POST` | `/api/auth/register` | تسجيل مستخدم جديد |
| `POST` | `/api/auth/login` | تسجيل الدخول |
| `POST` | `/api/auth/refresh` | تجديد الـ Token |
| `GET` | `/api/auth/me` | معلومات المستخدم الحالي |
| `POST` | `/api/auth/logout` | تسجيل الخروج |
| `POST` | `/api/auth/change-password` | تغيير كلمة المرور |

### تحليل الروابط

| الطريقة | المسار | الوصف |
|---------|--------|-------|
| `POST` | `/api/url/analyze` | تحليل رابط |
| `GET` | `/api/url/history` | سجل التحليلات |
| `GET` | `/api/url/history/:id` | تفاصيل تحليل |
| `POST` | `/api/url/report` | الإبلاغ عن رابط |
| `GET` | `/api/url/stats` | إحصائيات |

### تحليل النصوص

| الطريقة | المسار | الوصف |
|---------|--------|-------|
| `POST` | `/api/text/analyze` | تحليل نص (عربي/إنجليزي) |
| `POST` | `/api/text/analyze/email` | تحليل بريد إلكتروني (موضوع + محتوى + مرسل) |
| `POST` | `/api/text/analyze/sms` | تحليل رسالة SMS |
| `GET` | `/api/text/history` | سجل تحليلات النصوص |
| `GET` | `/api/text/stats` | إحصائيات تحليل النصوص |

### مراقبة الشبكة

| الطريقة | المسار | الوصف |
|---------|--------|-------|
| `GET` | `/api/network/status` | حالة المراقب |
| `GET` | `/api/network/live-stats` | إحصائيات حيّة (سرعة + تاريخ) |
| `GET` | `/api/network/alerts` | التنبيهات |
| `GET` | `/api/network/connections` | الاتصالات النشطة / الحزم المُلتقطة |
| `GET` | `/api/network/interfaces` | واجهات الشبكة |
| `POST` | `/api/network/start` | بدء المراقبة + التقاط الحزم (Scapy) |
| `POST` | `/api/network/stop` | إيقاف المراقبة |
| `POST` | `/api/network/scan` | فحص أمني |
| `POST` | `/api/network/analyze` | تحليل حركة المرور |
| `GET` | `/api/network/history` | سجل المراقبة |
| `POST` | `/api/network/alerts/:id/resolve` | حل تنبيه |
| `POST` | `/api/network/kmeans/baseline` | إنشاء خط أساس K-Means |
| `GET` | `/api/network/kmeans/status` | حالة نموذج K-Means |

### لوحة الإدارة (تحتاج صلاحية admin)

| الطريقة | المسار | الوصف |
|---------|--------|-------|
| `GET` | `/api/admin/stats` | إحصائيات النظام الشاملة |
| `GET` | `/api/admin/stats/chart/:type` | بيانات الرسوم البيانية |
| `GET` | `/api/admin/users` | قائمة المستخدمين (مع ترقيم وبحث) |
| `GET` | `/api/admin/users/:id` | تفاصيل مستخدم مع إحصائيات نشاطه |
| `PUT` | `/api/admin/users/:id` | تعديل مستخدم (دور/حالة) |
| `DELETE` | `/api/admin/users/:id` | حذف مستخدم |
| `POST` | `/api/admin/retrain` | إعادة تدريب النموذج |
| `GET` | `/api/admin/model/versions` | سجل إصدارات النماذج |
| `POST` | `/api/admin/model/rollback` | التراجع لإصدار سابق |
| `GET` | `/api/admin/model/drift` | تقرير انحراف النموذج |
| `GET/POST/DELETE` | `/api/admin/blacklist` | إدارة القائمة السوداء |
| `GET` | `/api/admin/reports` | تقارير المستخدمين |
| `POST` | `/api/admin/reports/:id/process` | معالجة تقرير (قبول/رفض) |
| `GET` | `/api/admin/reports/export` | تصدير التقارير المعتمدة (CSV) |
| `GET` | `/api/admin/logs` | سجلات النظام |

### أمثلة

```bash
# تحليل رابط
curl -X POST http://localhost:5000/api/url/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'

# تحليل نص عربي
curl -X POST http://localhost:5000/api/text/analyze \
  -H "Content-Type: application/json" \
  -d '{"text": "تم تعليق حسابك البنكي...", "language": "ar"}'

# فحص صحة النظام
curl http://localhost:5000/api/health
```

---

## 🧠 نماذج الذكاء الاصطناعي

### نظرة عامة على النماذج

| النموذج | المصدر | المهمة | المعمارية | الدقة | الحجم |
|---------|--------|--------|-----------|-------|-------|
| **كاشف الروابط** | تدريب محلي على [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) | كشف روابط تصيّد | XGBoost (87 خاصية حقيقية: URL + HTML + WHOIS + DNS) | 95.89% | < 2 MB |
| **محلل النصوص (إنجليزي)** | [ealvaradob/bert-finetuned-phishing](https://huggingface.co/ealvaradob/bert-finetuned-phishing) | كشف تصيّد في الإيميلات | BERT-Large (336M parameter) | 97.17% | 1.28 GB |
| **محلل النصوص (عربي)** | [aubmindlab/bert-base-arabertv2](https://huggingface.co/aubmindlab/bert-base-arabertv2) + Fine-tuning | كشف تصيّد في النصوص العربية | AraBERTv2 (135M parameter) | 94.96% | 540 MB |
| **مراقب الشبكة** | تدريب تلقائي | كشف أنماط شبكة شاذة | K-Means + Isolation Forest (هجين، 14 خاصية) | آني | <1 KB |

### خصائص كاشف الروابط (87 خاصية حقيقية)

النموذج يستخرج خصائص **حقيقية** من كل رابط عبر طلبات HTTP فعلية:

| الفئة | الخصائص | الوصف |
|--------|---------|-------|
| URL Lexical | 35 | طول، أحرف خاصة، نسبة الأرقام، Punycode |
| HTML Content | 18 | روابط، نماذج تسجيل دخول، iframes، عنوان الصفحة (عبر BeautifulSoup) |
| WHOIS | 3 | عمر النطاق، مدة التسجيل (عبر TCP port 43 مباشرة) |
| DNS/SSL | 4 | سجل DNS، شهادة SSL، فهرسة Google، PageRank |
| Reputation | 2 | PhishTank، حركة المرور المقدّرة |
| Redirect | 2 | عدد التحويلات HTTP الحقيقية |

### بيانات التدريب

| الداتاسيت | المصدر | العيّنات | الاستخدام |
|-----------|--------|---------|-----------|
| PhiUSIIL URL | [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) | ~7,658 | تدريب نموذج الروابط |
| Arabic Phishing Emails | [Kaggle](https://www.kaggle.com/datasets/rianshalyozbaky/arabic-phishing-and-legitimate-emails-samples) | 1,250 | تدريب النموذج العربي |
| APEC Bilingual Corpus | [Kaggle](https://www.kaggle.com/datasets/saidasalloum/englisharabic-phishing-email-corpus) | 300 | تدريب النموذج العربي |

### بدون النماذج (Graceful Degradation)

إذا لم تُحمَّل النماذج، النظام يتصرف كالتالي:
- **النصوص الإنجليزية** — يحاول التحميل من HuggingFace تلقائياً، ثم يلجأ للقواعد النصية
- **النصوص العربية** — يستخدم قواعد نصية معايرة (Calibrated Rule-Based) كبديل
- **الروابط** — يحتاج ملفات النموذج (`xgboost_model.json` + `scaler.pkl`)

---

## 🗄️ قاعدة البيانات

7 جداول أساسية:

| الجدول | الوصف |
|--------|-------|
| `users` | المستخدمون (username, email, role, password_hash) |
| `url_analysis` | نتائج تحليل الروابط |
| `text_analysis` | نتائج تحليل النصوص |
| `network_alerts` | تنبيهات مراقبة الشبكة |
| `user_reports` | تقارير المستخدمين (للتغذية الراجعة وإعادة التدريب) |
| `blacklist` | القائمة السوداء (روابط ونطاقات) |
| `system_logs` | سجلات النظام |

- **PostgreSQL 15** في بيئة الإنتاج
- **SQLite** تلقائياً في بيئة التطوير (لا يحتاج إعداد)

---

## 🐳 Docker

```bash
# نسخ ملف البيئة
copy backend/.env.example backend/.env

# بناء وتشغيل جميع الخدمات
docker compose up --build
```

الخدمات:

| الخدمة | المنفذ | الوصف |
|--------|--------|-------|
| Frontend | `5173` | واجهة المستخدم (Vite) |
| Backend | `5000` | REST API (Flask) |
| PostgreSQL | `5432` | قاعدة البيانات |
| Redis | `6379` | التخزين المؤقت |

---

## ⚙️ ملف البيئة (.env)

```env
# Flask
FLASK_APP=app.py
FLASK_ENV=development
SECRET_KEY=مفتاح_سري_عشوائي_64_حرف
JWT_SECRET_KEY=مفتاح_JWT_عشوائي_64_حرف

# Database
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/guardio_insight

# Redis (اختياري في التطوير)
REDIS_URL=redis://localhost:6379/0

# Admin
ADMIN_PASSWORD=كلمة_مرور_قوية

# APIs الخارجية (اختياري)
PHISHTANK_API_KEY=
GOOGLE_SAFE_BROWSING_API_KEY=
```

> القائمة الكاملة في `backend/.env.example`

---

## 🧪 الاختبار

```bash
# اختبارات الخادم الخلفي
cd backend
pytest

# مع تقرير التغطية
pytest --cov
```

---

## 🤝 المساهمة

1. Fork المشروع
2. أنشئ فرع جديد: `git checkout -b feature/ميزة-جديدة`
3. التزم التغييرات: `git commit -m 'إضافة ميزة جديدة'`
4. ارفع الفرع: `git push origin feature/ميزة-جديدة`
5. افتح Pull Request

---

## 📄 الترخيص

هذا المشروع مرخّص تحت رخصة MIT — راجع ملف [LICENSE](LICENSE) للتفاصيل.

---

## 📞 التواصل

- **البريد:** abdulmajeed.faisal.abdo@gmail.com
- **GitHub:** [@Abdulmajeedfaisal](https://github.com/Abdulmajeedfaisal)
- **الإبلاغ عن مشكلة:** [Issues](https://github.com/Abdulmajeedfaisal/guardio-insight/issues)

---

## 🙏 شكر وتقدير

| المشروع | الاستخدام |
|---------|-----------|
| [Flask](https://flask.palletsprojects.com/) | إطار العمل الخلفي |
| [React](https://react.dev/) | مكتبة واجهة المستخدم |
| [HuggingFace Transformers](https://huggingface.co/) | نماذج BERT |
| [XGBoost](https://xgboost.readthedocs.io/) | نموذج تصنيف الروابط |
| [Scapy](https://scapy.net/) | تحليل الشبكة |
| [AUB Mind Lab](https://huggingface.co/aubmindlab) | نموذج AraBERTv2 |
| [Lucide](https://lucide.dev/) | الأيقونات |

---

<div align="center">

**صُنع بـ ❤️ بواسطة [عبدالمجيد فيصل](https://github.com/Abdulmajeedfaisal)**

⭐ إذا أعجبك المشروع، لا تنسَ النجمة!

</div>