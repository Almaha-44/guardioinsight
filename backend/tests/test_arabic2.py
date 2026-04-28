# Test Arabic Phishing Detection - Without Exact Keywords
from ml_models.text_analyzer import TextAnalyzer

analyzer = TextAnalyzer()

# نص عربي احتيالي بدون الكلمات الثابتة
print('=' * 70)
print('Test 1: نص احتيالي بكلمات مختلفة (لا توجد في القائمة)')
print('=' * 70)

# نص احتيالي بكلمات غير موجودة في القائمة
test1 = '''مبروك عليك! لقد ربحت سيارة BMW جديدة!
اضغط على الرابط لاستلام جائزتك الكبرى: http://scam-site.xyz/claim
أرسل لنا رقم هاتفك ورقم بطاقتك المصرفية الآن!'''

prediction, confidence, features = analyzer.predict(test1, 'sms')
print(f'Text: {test1[:100]}...')
print(f'Prediction: {prediction}')
print(f'Confidence: {confidence}%')
print(f'Keywords Found: {features["keywords_found"]}')
print(f'Urgency: {features["urgency_indicators"]}')
print(f'URL Count: {features["url_count"]}')
print()

# نص احتيالي آخر
print('=' * 70)
print('Test 2: نص احتيالي بأسلوب مختلف تماماً')
print('=' * 70)

test2 = '''أنت الفائز المحظوظ بمبلغ مليون ريال سعودي!
للحصول على المبلغ، زر الموقع التالي: http://lottery-fake.com
وأدخل بياناتك الشخصية كاملة'''

prediction, confidence, features = analyzer.predict(test2, 'sms')
print(f'Text: {test2[:100]}...')
print(f'Prediction: {prediction}')
print(f'Confidence: {confidence}%')
print(f'Keywords Found: {features["keywords_found"]}')
print(f'Has Money Mention: {features["has_money_mention"]}')
print()

# نص عادي آمن
print('=' * 70)
print('Test 3: نص عادي آمن')
print('=' * 70)

test3 = '''السلام عليكم، كيف حالك اليوم؟
أتمنى أن تكون بخير. هل يمكننا الاجتماع غداً لمناقشة المشروع؟
تحياتي'''

prediction, confidence, features = analyzer.predict(test3, 'sms')
print(f'Text: {test3[:100]}...')
print(f'Prediction: {prediction}')
print(f'Confidence: {confidence}%')
print(f'Keywords Found: {features["keywords_found"]}')
print()

# نص احتيالي بدون URL وبدون كلمات ثابتة
print('=' * 70)
print('Test 4: نص احتيالي بدون رابط وبدون كلمات ثابتة')
print('=' * 70)

test4 = '''لقد تم اختيارك للفوز بجهاز ايفون!
اتصل بنا الآن على الرقم 0500000000
لا تفوت هذه الفرصة الذهبية'''

prediction, confidence, features = analyzer.predict(test4, 'sms')
print(f'Text: {test4[:100]}...')
print(f'Prediction: {prediction}')
print(f'Confidence: {confidence}%')
print(f'Keywords Found: {features["keywords_found"]}')
print()

# عرض الكلمات الثابتة
print('=' * 70)
print('الكلمات العربية الثابتة في النظام:')
print('=' * 70)
print(analyzer.phishing_keywords_ar)
