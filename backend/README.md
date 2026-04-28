# الخادم الخلفي — Guardio Insight

واجهة برمجة تطبيقات REST مبنية بـ Flask تُشغّل منصة Guardio Insight لمكافحة التصيّد الاحتيالي.

## التشغيل السريع

```bash
# 1. إنشاء وتفعيل البيئة الافتراضية
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux/Mac

# 2. تثبيت المتطلبات
pip install -r requirements.txt

# 3. إعداد ملف البيئة
copy .env.example .env
# عدّل القيم في .env

# 4. تهيئة قاعدة البيانات
python manage.py init_db
python manage.py create_admin       # يحتاج ADMIN_PASSWORD في .env
python manage.py seed_blacklist

# 5. تشغيل الخادم
flask run --port 5000
```

الخادم يعمل على: `http://localhost:5000`

---

## التقنيات المستخدمة

| التقنية | الإصدار | الغرض |
|---------|---------|-------|
| Python | 3.8+ | بيئة التشغيل |
| Flask | 3.0.0 | إطار العمل |
| SQLAlchemy | 2.0.23 | ربط قواعد البيانات |
| Flask-JWT-Extended | 4.6.0 | المصادقة |
| PyTorch | 2.4.1 | استدلال التعلم العميق |
| Transformers | 4.46.3 | تحميل نماذج BERT |
| XGBoost | 2.0.3 | تصنيف الروابط |
| scikit-learn | 1.3.2 | أدوات التعلم الآلي و K-Means |
| APScheduler | 3.10.4 | إعادة التدريب التلقائية |

---

## مرجع واجهة البرمجة (API)

### فحص النظام
- `GET /api/health` — حالة صحة النظام
- `GET /api/health/ping` — اختبار الاتصال
- `GET /api/health/stats` — إحصائيات النظام

### المصادقة
- `POST /api/auth/register` — إنشاء حساب جديد
- `POST /api/auth/login` — تسجيل الدخول
- `POST /api/auth/refresh` — تجديد رمز JWT
- `GET /api/auth/me` — الملف الشخصي للمستخدم الحالي
- `POST /api/auth/logout` — تسجيل الخروج
- `POST /api/auth/change-password` — تغيير كلمة المرور

### تحليل الروابط
- `POST /api/url/analyze` — تحليل رابط (استخراج 87 خاصية + تحقق متعدد المصادر)
- `GET /api/url/history` — سجل التحليلات
- `GET /api/url/history/:id` — تفاصيل تحليل محدد
- `POST /api/url/report` — الإبلاغ عن تنبؤ خاطئ
- `GET /api/url/stats` — إحصائيات التحليل

### تحليل النصوص
- `POST /api/text/analyze` — تحليل نص (كشف تلقائي عربي/إنجليزي)
- `POST /api/text/analyze/email` — تحليل بريد إلكتروني (موضوع + محتوى + مرسل)
- `POST /api/text/analyze/sms` — تحليل رسالة SMS
- `GET /api/text/history` — سجل التحليلات
- `GET /api/text/stats` — إحصائيات التحليل

### مراقبة الشبكة
- `GET /api/network/status` — حالة المراقب
- `GET /api/network/interfaces` — واجهات الشبكة
- `GET /api/network/stats` — إحصائيات عامة
- `GET /api/network/live-stats` — مقاييس حركة المرور الحيّة
- `GET /api/network/connections` — الاتصالات النشطة
- `GET /api/network/alerts` — التنبيهات الأمنية
- `POST /api/network/start` — بدء المراقبة
- `POST /api/network/stop` — إيقاف المراقبة
- `POST /api/network/scan` — فحص أمني شامل
- `POST /api/network/analyze` — تحليل أنماط حركة المرور
- `GET /api/network/history` — سجل المراقبة
- `POST /api/network/alerts/:id/resolve` — حل تنبيه
- `POST /api/network/kmeans/baseline` — إنشاء خط أساس K-Means
- `GET /api/network/kmeans/status` — حالة نموذج K-Means

### لوحة الإدارة (تحتاج صلاحية admin)
- `GET /api/admin/stats` — إحصائيات النظام الشاملة
- `GET /api/admin/stats/chart/:type` — بيانات الرسوم البيانية (يومي/أسبوعي)
- `GET /api/admin/users` — قائمة المستخدمين (مع ترقيم وبحث)
- `GET /api/admin/users/:id` — تفاصيل مستخدم مع إحصائيات نشاطه
- `PUT /api/admin/users/:id` — تعديل مستخدم (الدور/الحالة)
- `DELETE /api/admin/users/:id` — حذف مستخدم
- `GET/POST/DELETE /api/admin/blacklist` — إدارة القائمة السوداء
- `GET /api/admin/reports` — تقارير المستخدمين (فلترة حسب الحالة)
- `POST /api/admin/reports/:id/process` — معالجة تقرير (قبول/رفض)
- `GET /api/admin/reports/export` — تصدير التقارير المعتمدة (CSV)
- `GET /api/admin/logs` — سجلات تدقيق النظام
- `POST /api/admin/retrain` — إعادة تدريب النموذج (reports/dataset/incremental)
- `GET /api/admin/model/versions` — سجل إصدارات النماذج
- `POST /api/admin/model/rollback` — التراجع لإصدار سابق
- `GET /api/admin/model/drift` — تقرير انحراف البيانات (KS-test + PSI)

---

## الإعدادات

### متغيرات البيئة (.env)

| المتغير | الوصف | مطلوب |
|---------|-------|-------|
| `SECRET_KEY` | مفتاح Flask السري | نعم |
| `JWT_SECRET_KEY` | مفتاح توقيع JWT | نعم |
| `DATABASE_URL` | سلسلة اتصال PostgreSQL | لا (الافتراضي SQLite) |
| `REDIS_URL` | سلسلة اتصال Redis | لا (يعمل بدونه) |
| `ADMIN_PASSWORD` | كلمة مرور حساب المشرف | عند `create_admin` |
| `PHISHTANK_API_KEY` | مفتاح التحقق من PhishTank | لا (يُعطّل المصدر) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | مفتاح Google Safe Browsing | لا (يُعطّل المصدر) |

### البيئات

| البيئة | قاعدة البيانات | وضع Debug | ملاحظات |
|--------|---------------|-----------|---------|
| `development` | SQLite (تلقائي) | مفعّل | الافتراضي |
| `production` | PostgreSQL | معطّل | HTTPS + ترويسات OWASP 2025 |
| `testing` | SQLite (في الذاكرة) | معطّل | للاختبارات الآلية |

---

## استكشاف الأخطاء

### المنفذ مستخدم
```bash
flask run --port 5001
```

### أخطاء قاعدة البيانات
```bash
# الافتراضي: SQLite (لا يحتاج إعداد)
# لـ PostgreSQL: اضبط DATABASE_URL في .env
```

### نماذج BERT مفقودة
```bash
# من جذر المشروع:
backend\venv\Scripts\python.exe download_models.py
```
