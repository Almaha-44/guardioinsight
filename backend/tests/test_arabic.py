# Test Arabic Phishing Detection
from ml_models.text_analyzer import TextAnalyzer

analyzer = TextAnalyzer()

# نص عربي احتيالي واضح
arabic_phishing = '''عاجل! تم تعليق حسابك البنكي بسبب نشاط مشبوه.
يرجى تحديث بياناتك فوراً من خلال الرابط التالي: http://fake-bank.tk/login
أدخل كلمة المرور وبطاقة الائتمان لتأكيد هويتك.'''

print('=' * 60)
print('Testing Arabic Phishing Text')
print('=' * 60)
print(f'Text: {arabic_phishing[:100]}...')
print()

prediction, confidence, features = analyzer.predict(arabic_phishing, 'sms')

print(f'Language Detected: {features["language"]}')
print(f'Prediction: {prediction}')
print(f'Confidence: {confidence}%')
print(f'Keywords Found: {features["keywords_found"]}')
print(f'Keyword Count: {features["keyword_count"]}')
print(f'Urgency Indicators: {features["urgency_indicators"]}')
print(f'URL Count: {features["url_count"]}')
print(f'Has Money Mention: {features["has_money_mention"]}')
print(f'Has Personal Info Request: {features["has_personal_info_request"]}')
print('=' * 60)
