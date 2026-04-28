"""
Text Analyzer Module - Guardio Insight
Detects phishing in emails, SMS, and social media content

Models:
  - English: ealvaradob/bert-finetuned-phishing (BERT-Large, 336M params)
  - Arabic: AraBERTv2 fine-tuned on 1585 Arabic phishing samples (94.96% accuracy)
"""
import re
import os
import torch
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
    pipeline
)
import nltk
from typing import Dict, Tuple, List, Optional
import logging

# Setup logging
logger = logging.getLogger(__name__)


class TextAnalyzer:
    """
    AI-powered text analysis for phishing detection
    Supports: Email, SMS, Social Media content
    Languages: English, Arabic
    """

    def __init__(self, model_name: str = "ealvaradob/bert-finetuned-phishing", auto_init: bool = True):
        """
        Initialize Text Analyzer with pre-trained models
        
        Supports:
        - English: ealvaradob/bert-finetuned-phishing
                   (BERT-Large fine-tuned on URLs, emails, SMS, websites for phishing detection)
        - Arabic: AraBERTv2 fine-tuned on 1585 Arabic phishing samples
                  Falls back to calibrated rule-based if model unavailable
        
        Args:
            model_name: HuggingFace model name for English phishing detection
            auto_init: Automatically initialize model on creation (default: True)
        """
        # English model
        self.model_name = model_name
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.model = None
        self.tokenizer = None
        self.classifier = None
        self._initialized = False
        
        # Arabic model — Fine-tuned AraBERTv2
        self.ar_model = None
        self.ar_tokenizer = None
        self.ar_classifier = None
        self._ar_initialized = False
        self._ar_mode = None

        # Local model paths
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.local_model_path = os.path.join(base_dir, 'text_detector', 'bert_english')
        self.local_ar_model_path = os.path.join(base_dir, 'arabic_detector')

        # Auto-initialize if requested
        if auto_init:
            logger.info("Auto-initializing models...")
            self.initialize()

        # Phishing indicators (keywords)
        self.phishing_keywords_en = [
            'urgent', 'verify', 'suspended', 'confirm', 'account',
            'password', 'click here', 'limited time', 'act now',
            'winner', 'congratulations', 'prize', 'lottery',
            'bank', 'credit card', 'social security', 'ssn',
            'login', 'update', 'expire', 'immediately',
            'free', 'gift', 'offer', 'deal', 'discount',
            'wire transfer', 'western union', 'bitcoin',
            'inheritance', 'beneficiary', 'million dollars'
        ]

        self.phishing_keywords_ar = [
            'عاجل', 'تحقق', 'معلق', 'تأكيد', 'حساب',
            'كلمة المرور', 'انقر هنا', 'وقت محدود', 'تصرف الآن',
            'فائز', 'تهانينا', 'جائزة', 'يانصيب', 'فزت',
            'بنك', 'بطاقة ائتمان', 'تسجيل الدخول',
            'تحديث', 'انتهاء', 'فوراً', 'مجاني',
            'هدية', 'عرض', 'خصم', 'تحويل', 'ميراث',
            'بياناتك', 'معلوماتك', 'أدخل', 'مليون', 'دولار',
            'ربحت', 'مبروك', 'سحب', 'رصيد', 'تعليق'
        ]

        # Social engineering patterns
        self.urgency_patterns = [
            r'within \d+ hours?',
            r'expires? (today|tomorrow|soon)',
            r'last chance',
            r'final notice',
            r'immediate action required',
            r'immediately',
            r'urgent',
            r'act now',
            r'suspended',
            r'will be (closed|suspended|terminated)',
            r'خلال \d+ ساع',
            r'ينتهي (اليوم|غداً|قريباً)',
            r'فرصة أخيرة',
            r'إشعار نهائي',
            r'فوراً',
            r'عاجل'
        ]

        # Download NLTK data
        try:
            nltk.data.find('tokenizers/punkt')
        except LookupError:
            nltk.download('punkt', quiet=True)
            nltk.download('stopwords', quiet=True)

    def initialize(self) -> bool:
        """
        Load the model and tokenizer
        Called lazily on first prediction
        Tries local model first, then falls back to HuggingFace

        Returns:
            True if initialization successful
        """
        if self._initialized:
            return True

        # Try loading from local path first
        if os.path.exists(self.local_model_path) and os.path.isdir(self.local_model_path):
            try:
                logger.info(f"Loading model from local path: {self.local_model_path}")

                # Load tokenizer and model from local files only
                self.tokenizer = AutoTokenizer.from_pretrained(
                    self.local_model_path,
                    local_files_only=True
                )
                self.model = AutoModelForSequenceClassification.from_pretrained(
                    self.local_model_path,
                    local_files_only=True
                )
                self.model.to(self.device)
                self.model.eval()

                # Create pipeline for easier inference
                self.classifier = pipeline(
                    "text-classification",
                    model=self.model,
                    tokenizer=self.tokenizer,
                    device=0 if self.device == "cuda" else -1
                )

                self._initialized = True
                logger.info("Model loaded successfully from local path")
                return True

            except Exception as e:
                logger.warning(f"Failed to load local model: {str(e)}")
                logger.info("Falling back to HuggingFace...")

        # Fallback: Try loading from HuggingFace
        try:
            logger.info(f"Loading model from HuggingFace: {self.model_name}")

            # Load tokenizer and model from HuggingFace
            self.tokenizer = AutoTokenizer.from_pretrained(self.model_name)
            self.model = AutoModelForSequenceClassification.from_pretrained(
                self.model_name
            )
            self.model.to(self.device)
            self.model.eval()

            # Create pipeline for easier inference
            self.classifier = pipeline(
                "text-classification",
                model=self.model,
                tokenizer=self.tokenizer,
                device=0 if self.device == "cuda" else -1
            )

            self._initialized = True
            logger.info("Model loaded successfully from HuggingFace")
            return True

        except Exception as e:
            logger.error(f"Failed to load model: {str(e)}")
            return False

    def _initialize_arabic(self) -> bool:
        """
        Initialize Arabic phishing detection model.
        Loads fine-tuned AraBERTv2 from arabic_detector/, falls back to rule-based.
        """
        if self._ar_initialized:
            return True
        
        # Load fine-tuned AraBERT model
        if os.path.exists(self.local_ar_model_path) and os.path.isdir(self.local_ar_model_path):
            try:
                logger.info(f"Loading fine-tuned Arabic model from: {self.local_ar_model_path}")
                self.ar_tokenizer = AutoTokenizer.from_pretrained(
                    self.local_ar_model_path, local_files_only=True
                )
                self.ar_model = AutoModelForSequenceClassification.from_pretrained(
                    self.local_ar_model_path, local_files_only=True
                )
                self.ar_model.to(self.device)
                self.ar_model.eval()
                self.ar_classifier = pipeline(
                    "text-classification",
                    model=self.ar_model,
                    tokenizer=self.ar_tokenizer,
                    device=0 if self.device == "cuda" else -1
                )
                self._ar_initialized = True
                self._ar_mode = 'finetuned'
                logger.info("Arabic fine-tuned AraBERTv2 model loaded successfully")
                return True
            except Exception as e:
                logger.warning(f"Failed to load fine-tuned Arabic model: {e}")
        
        logger.warning("No Arabic ML model available, using rule-based only")
        self._ar_mode = None
        return False

    def detect_language(self, text: str) -> str:
        """
        Detect if text is Arabic or English

        Args:
            text: Input text

        Returns:
            'ar' for Arabic, 'en' for English
        """
        arabic_pattern = re.compile(r'[\u0600-\u06FF]')
        arabic_chars = len(arabic_pattern.findall(text))
        total_chars = len(re.findall(r'\w', text))

        if total_chars == 0:
            return 'en'

        arabic_ratio = arabic_chars / total_chars
        return 'ar' if arabic_ratio > 0.3 else 'en'

    def extract_features(self, text: str) -> Dict:
        """
        Extract features from text for analysis

        Args:
            text: Input text

        Returns:
            Dictionary of extracted features
        """
        language = self.detect_language(text)
        text_lower = text.lower()

        # Select keywords based on language
        keywords = self.phishing_keywords_ar if language == 'ar' else self.phishing_keywords_en

        # Count keyword matches
        keyword_matches = []
        for keyword in keywords:
            if keyword.lower() in text_lower:
                keyword_matches.append(keyword)

        # Check urgency patterns
        urgency_found = []
        for pattern in self.urgency_patterns:
            if re.search(pattern, text_lower, re.IGNORECASE):
                urgency_found.append(pattern)

        # Extract URLs
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        urls = re.findall(url_pattern, text)

        # Extract email addresses
        email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        emails = re.findall(email_pattern, text)

        # Check for suspicious patterns
        has_money_mention = bool(re.search(r'\$[\d,]+|\d+\s*(dollars?|usd|ريال|دولار)|مليون|ألف|thousand|million', text_lower))
        has_personal_info_request = any(word in text_lower for word in [
            'ssn', 'social security', 'credit card', 'bank account',
            'رقم الهوية', 'بطاقة الائتمان', 'الحساب البنكي',
            'بياناتك', 'معلوماتك', 'أدخل بيانات', 'enter your'
        ])

        # Calculate text statistics
        word_count = len(text.split())
        char_count = len(text)

        return {
            'language': language,
            'word_count': word_count,
            'char_count': char_count,
            'keyword_count': len(keyword_matches),
            'keywords_found': keyword_matches[:10],  # Limit to 10
            'urgency_indicators': len(urgency_found),
            'urgency_patterns': urgency_found[:5],
            'url_count': len(urls),
            'urls_found': urls[:5],
            'email_count': len(emails),
            'emails_found': emails[:5],
            'has_money_mention': has_money_mention,
            'has_personal_info_request': has_personal_info_request
        }

    def predict(self, text: str, text_type: str = 'general') -> Tuple[str, float, Dict]:
        """
        Predict if text is phishing or legitimate

        Args:
            text: Input text to analyze
            text_type: Type of text ('email', 'sms', 'social', 'general')

        Returns:
            Tuple of (prediction, confidence, features)
        """
        # Extract features first to detect language
        features = self.extract_features(text)

        # For Arabic text: fine-tuned AraBERT > rule-based
        if features.get('language') == 'ar':
            # Lazy init Arabic model on first Arabic text
            if not self._ar_initialized:
                self._initialize_arabic()
            
            if self._ar_initialized and self.ar_classifier is not None:
                try:
                    truncated = text[:512 * 4]
                    
                    # Fine-tuned AraBERTv2 classification
                    result = self.ar_classifier(truncated)[0]
                    label = result['label'].lower()
                    score = result['score']
                    if 'label_1' in label or 'phishing' in label:
                        ar_pred, ar_conf = 'Phishing', score * 100
                    else:
                        ar_pred, ar_conf = 'Safe', score * 100
                    features['_ar_model'] = 'arabert-finetuned'
                    
                    # Enhance: if rules catch obvious phishing with higher conf
                    rule_pred, rule_conf, _ = self._rule_based_prediction(text, text_type)
                    if rule_pred == 'Phishing' and rule_conf > ar_conf:
                        features['_ar_override'] = 'rule_based_higher'
                        return rule_pred, rule_conf, features
                    
                    return ar_pred, round(ar_conf, 2), features
                    
                except Exception as e:
                    logger.warning(f"Arabic model prediction failed: {e}")
            
            return self._rule_based_prediction(text, text_type)

        # Initialize model if needed
        if not self._initialized:
            if not self.initialize():
                # Fallback to rule-based detection
                return self._rule_based_prediction(text, text_type)

        try:
            # Truncate text if too long
            max_length = 512
            truncated_text = text[:max_length * 4]  # Approximate character limit

            # Get model prediction
            result = self.classifier(truncated_text)[0]

            # Parse result
            label = result['label'].lower()
            score = result['score']

            # Determine prediction based on label
            # Model labels: LABEL_0 = Safe, LABEL_1 = Phishing (typically)
            if 'label_1' in label or 'phishing' in label or 'spam' in label or 'malicious' in label:
                prediction = 'Phishing'
                confidence = score * 100
            elif 'label_0' in label or 'safe' in label or 'legitimate' in label or 'ham' in label or 'benign' in label:
                prediction = 'Safe'
                confidence = score * 100
            else:
                # Unknown label - use features to decide
                prediction = 'Phishing' if score > 0.5 else 'Safe'
                confidence = score * 100 if score > 0.5 else (1 - score) * 100

            # Override with rule-based if model confidence is low and features suggest otherwise
            if confidence < 70:
                rule_pred, rule_conf, _ = self._rule_based_prediction(text, text_type)
                if rule_conf > confidence:
                    prediction = rule_pred
                    confidence = rule_conf

            # Adjust confidence based on features
            confidence = self._adjust_confidence(confidence, features, prediction)

            return prediction, round(confidence, 2), features

        except Exception as e:
            logger.error(f"Model prediction failed: {str(e)}")
            return self._rule_based_prediction(text, text_type)

    def _rule_based_prediction(self, text: str, text_type: str) -> Tuple[str, float, Dict]:
        """
        Fallback rule-based prediction with calibrated weights.
        Weights have been adjusted to reduce false positives while maintaining
        detection of real phishing patterns.

        Args:
            text: Input text
            text_type: Type of text

        Returns:
            Tuple of (prediction, confidence, features)
        """
        features = self.extract_features(text)

        # Calculate risk score with calibrated weights
        risk_score = 0

        # Keyword matches (calibrated: was 8, now 6 — reduces false positives)
        risk_score += min(features['keyword_count'] * 6, 30)  # capped at 30

        # Urgency indicators (calibrated: was 20, now 15)
        risk_score += min(features['urgency_indicators'] * 15, 30)  # capped at 30

        # URLs in text (calibrated: was 15, now 12)
        risk_score += min(features['url_count'] * 12, 24)  # capped at 24

        # Money mentions
        if features['has_money_mention']:
            risk_score += 20  # was 25

        # Personal info requests (strong signal)
        if features['has_personal_info_request']:
            risk_score += 25  # was 30

        # Combo patterns (reduced from aggressive values)
        if features['keyword_count'] >= 3 and features['url_count'] > 0:
            risk_score += 20  # was 30

        if features['urgency_indicators'] > 0 and features['url_count'] > 0:
            risk_score += 18  # was 25

        # Prize/lottery scam pattern
        if features['keyword_count'] >= 2 and features['has_money_mention']:
            risk_score += 20  # was 25

        # Personal info + keywords
        if features['has_personal_info_request'] and features['keyword_count'] >= 1:
            risk_score += 15  # was 20

        # Apply damping for very high scores to prevent over-confidence
        if risk_score > 80:
            risk_score = 80 + (risk_score - 80) * 0.3  # diminishing returns above 80

        # Normalize to 0-100
        confidence = min(risk_score, 98)  # never 100% from rules

        # Unified threshold (was 35 for Arabic, 40 for English — now unified)
        threshold = 40

        if confidence >= threshold:
            prediction = 'Phishing'
        else:
            prediction = 'Safe'
            confidence = 100 - confidence

        return prediction, round(confidence, 2), features

    def _adjust_confidence(self, confidence: float, features: Dict, prediction: str) -> float:
        """
        Adjust confidence based on extracted features

        Args:
            confidence: Initial confidence from model
            features: Extracted features
            prediction: Model prediction

        Returns:
            Adjusted confidence
        """
        adjustment = 0

        if prediction == 'Phishing':
            # Increase confidence for phishing indicators
            adjustment += features['keyword_count'] * 2
            adjustment += features['urgency_indicators'] * 3
            if features['has_money_mention']:
                adjustment += 5
            if features['has_personal_info_request']:
                adjustment += 10
        else:
            # Decrease confidence if phishing indicators present
            adjustment -= features['keyword_count'] * 2
            adjustment -= features['urgency_indicators'] * 3

        adjusted = confidence + adjustment
        return max(0, min(100, adjusted))

    def get_severity(self, confidence: float, prediction: str) -> str:
        """
        Calculate severity level

        Args:
            confidence: Confidence score
            prediction: Prediction result

        Returns:
            Severity level (Low/Medium/High)
        """
        if prediction == 'Safe':
            return 'Low'

        if confidence >= 85:
            return 'High'
        elif confidence >= 60:
            return 'Medium'
        else:
            return 'Low'

    def explain_prediction(self, features: Dict, prediction: str, language: str = 'en') -> str:
        """
        Generate human-readable explanation

        Args:
            features: Extracted features
            prediction: Prediction result
            language: Output language ('en' or 'ar')

        Returns:
            Explanation string
        """
        explanations = []

        if language == 'ar':
            if prediction == 'Phishing':
                if features['keyword_count'] > 0:
                    explanations.append(f"⚠️ يحتوي على {features['keyword_count']} كلمات مشبوهة")
                if features['urgency_indicators'] > 0:
                    explanations.append("⚠️ يحتوي على عبارات استعجال")
                if features['has_money_mention']:
                    explanations.append("⚠️ يذكر مبالغ مالية")
                if features['has_personal_info_request']:
                    explanations.append("⚠️ يطلب معلومات شخصية حساسة")
                if features['url_count'] > 0:
                    explanations.append(f"⚠️ يحتوي على {features['url_count']} روابط")
            else:
                explanations.append("✅ لم يتم اكتشاف أنماط احتيالية")
        else:
            if prediction == 'Phishing':
                if features['keyword_count'] > 0:
                    explanations.append(f"⚠️ Contains {features['keyword_count']} suspicious keywords")
                if features['urgency_indicators'] > 0:
                    explanations.append("⚠️ Contains urgency language")
                if features['has_money_mention']:
                    explanations.append("⚠️ Mentions money or financial amounts")
                if features['has_personal_info_request']:
                    explanations.append("⚠️ Requests sensitive personal information")
                if features['url_count'] > 0:
                    explanations.append(f"⚠️ Contains {features['url_count']} URLs")
            else:
                explanations.append("✅ No phishing patterns detected")

        return " | ".join(explanations) if explanations else "Analysis complete"

    def get_recommendations(self, prediction: str, severity: str, language: str = 'en') -> List[str]:
        """
        Get security recommendations

        Args:
            prediction: Prediction result
            severity: Severity level
            language: Output language

        Returns:
            List of recommendations
        """
        if language == 'ar':
            if prediction == 'Safe':
                return [
                    "✅ هذا المحتوى يبدو آمناً",
                    "💡 تحقق دائماً من هوية المرسل",
                    "💡 لا تشارك معلوماتك الشخصية عبر الرسائل"
                ]
            else:
                recommendations = [
                    "🚫 لا تنقر على أي روابط في هذه الرسالة",
                    "🚫 لا تشارك أي معلومات شخصية",
                    "📧 أبلغ عن هذه الرسالة كاحتيال",
                    "🔒 لا ترد على هذه الرسالة"
                ]
                if severity == 'High':
                    recommendations.insert(0, "⚠️ خطر عالي: هذه رسالة احتيالية على الأرجح")
                return recommendations
        else:
            if prediction == 'Safe':
                return [
                    "✅ This content appears to be safe",
                    "💡 Always verify the sender's identity",
                    "💡 Never share personal information via messages"
                ]
            else:
                recommendations = [
                    "🚫 DO NOT click any links in this message",
                    "🚫 DO NOT share any personal information",
                    "📧 Report this message as phishing/spam",
                    "🔒 DO NOT reply to this message"
                ]
                if severity == 'High':
                    recommendations.insert(0, "⚠️ HIGH RISK: This is very likely a phishing attempt")
                return recommendations


# Singleton instance
_text_analyzer = None

def get_text_analyzer(auto_init: bool = True) -> TextAnalyzer:
    """
    Get or create TextAnalyzer singleton

    Args:
        auto_init: Automatically initialize BERT model (default: True)
    """
    global _text_analyzer
    if _text_analyzer is None:
        _text_analyzer = TextAnalyzer(auto_init=auto_init)
    return _text_analyzer
