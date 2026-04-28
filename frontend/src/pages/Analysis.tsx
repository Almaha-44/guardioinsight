import React, { useState } from 'react';
import { analyzeContent, urlAPI } from '../services/apiService';
import { AnalysisResult, RiskLevel } from '../types';
import { AlertTriangle, CheckCircle, XCircle, Search, Loader2, FileText, Link as LinkIcon, AlertOctagon, Flag, ChevronDown, ChevronUp, Shield, Globe, FileCode, BarChart3, LinkIcon as LinkIcon2 } from 'lucide-react';
import { useApp } from '../context/AppContext';

const Analysis: React.FC = () => {
  const [inputType, setInputType] = useState<'URL' | 'Text'>('URL');
  const [inputValue, setInputValue] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reportSent, setReportSent] = useState(false);
  const [reportLoading, setReportLoading] = useState(false);
  const [expandedCategories, setExpandedCategories] = useState<Record<string, boolean>>({});

  const { language, t } = useApp();

  const toggleCategory = (cat: string) => {
    setExpandedCategories(prev => ({ ...prev, [cat]: !prev[cat] }));
  };

  const handleAnalyze = async () => {
    if (!inputValue.trim()) return;

    setLoading(true);
    setResult(null);
    setError(null);
    setReportSent(false);

    try {
      const data = await analyzeContent(inputValue, inputType, language);
      setResult(data);
    } catch (err: any) {
      console.error('Analysis error:', err);
      setError(
        language === 'ar'
          ? `خطأ في التحليل: ${err.message}`
          : `Analysis error: ${err.message}`
      );
    } finally {
      setLoading(false);
    }
  };

  const handleReport = async () => {
    if (!result || !inputValue.trim() || reportSent) return;
    setReportLoading(true);
    try {
      const correctLabel = result.classification === RiskLevel.Safe ? 'phishing' : 'safe';
      await urlAPI.report(inputValue, correctLabel, result.classification);
      setReportSent(true);
    } catch (err: any) {
      console.error('Report error:', err);
    } finally {
      setReportLoading(false);
    }
  };

  const getStatusColor = (level: RiskLevel) => {
    switch (level) {
      case RiskLevel.Safe: return 'text-green-600 dark:text-green-500 bg-green-50 dark:bg-green-500/10 border-green-200 dark:border-green-500/20';
      case RiskLevel.Medium: return 'text-yellow-600 dark:text-yellow-500 bg-yellow-50 dark:bg-yellow-500/10 border-yellow-200 dark:border-yellow-500/20';
      case RiskLevel.Dangerous: return 'text-red-600 dark:text-red-500 bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/20';
      default: return 'text-gray-500';
    }
  };

  const getStatusIcon = (level: RiskLevel) => {
    switch (level) {
      case RiskLevel.Safe: return <CheckCircle className="h-12 w-12 text-green-500" />;
      case RiskLevel.Medium: return <AlertTriangle className="h-12 w-12 text-yellow-500" />;
      case RiskLevel.Dangerous: return <AlertOctagon className="h-12 w-12 text-red-500" />;
      default: return <Search className="h-12 w-12" />;
    }
  };

  const getTranslatedRisk = (level: RiskLevel) => {
    if (language === 'en') return level;
    switch (level) {
      case RiskLevel.Safe: return t('result_safe');
      case RiskLevel.Medium: return t('result_medium');
      case RiskLevel.Dangerous: return t('result_dangerous');
      default: return level;
    }
  }

  // Quick test examples
  const testExamples = {
    safeURL: 'https://www.google.com',
    phishingURL: 'http://secure-paypa1-login.com/verify',
    safeText: 'Hi John, just wanted to follow up on our meeting yesterday.',
    phishingText: 'URGENT: Your bank account has been suspended! Click here immediately to verify your identity.',
  };

  // ترجمة severity
  const translateSeverity = (sev: string) => {
    if (language === 'en') return sev;
    switch (sev) {
      case 'Low': return 'منخفض';
      case 'Medium': return 'متوسط';
      case 'High': return 'عالي';
      default: return sev;
    }
  };

  // ========================================
  // ترجمة أسماء جميع الـ Features (87+ URL + Text)
  // ========================================
  const featureLabels: Record<string, { en: string; ar: string; category: string }> = {
    // URL Structure
    'length_url': { en: 'URL Length', ar: 'طول الرابط', category: 'url' },
    'length_hostname': { en: 'Hostname Length', ar: 'طول اسم المضيف', category: 'url' },
    'ip': { en: 'IP Address in URL', ar: 'عنوان IP في الرابط', category: 'url' },
    'nb_dots': { en: 'Number of Dots', ar: 'عدد النقاط', category: 'url' },
    'nb_hyphens': { en: 'Number of Hyphens', ar: 'عدد الشُرط', category: 'url' },
    'nb_at': { en: '@ Symbols', ar: 'رمز @', category: 'url' },
    'nb_qm': { en: 'Question Marks', ar: 'علامات استفهام', category: 'url' },
    'nb_and': { en: '& Symbols', ar: 'رمز &', category: 'url' },
    'nb_or': { en: '| Symbols', ar: 'رمز |', category: 'url' },
    'nb_eq': { en: '= Symbols', ar: 'رمز =', category: 'url' },
    'nb_underscore': { en: 'Underscores', ar: 'شُرط سفلية', category: 'url' },
    'nb_tilde': { en: 'Tilde (~)', ar: 'رمز ~', category: 'url' },
    'nb_percent': { en: 'Percent Signs', ar: 'رمز %', category: 'url' },
    'nb_slash': { en: 'Slashes', ar: 'خطوط مائلة', category: 'url' },
    'nb_star': { en: 'Asterisks', ar: 'نجوم *', category: 'url' },
    'nb_colon': { en: 'Colons', ar: 'نقطتين :', category: 'url' },
    'nb_comma': { en: 'Commas', ar: 'فواصل', category: 'url' },
    'nb_semicolumn': { en: 'Semicolons', ar: 'فاصلة منقوطة', category: 'url' },
    'nb_dollar': { en: 'Dollar Signs', ar: 'رمز $', category: 'url' },
    'nb_space': { en: 'Spaces', ar: 'مسافات', category: 'url' },
    'nb_www': { en: 'WWW Count', ar: 'عدد www', category: 'url' },
    'nb_com': { en: '.com Count', ar: 'عدد .com', category: 'url' },
    'nb_dslash': { en: 'Double Slashes', ar: 'خطوط مزدوجة //', category: 'url' },
    'http_in_path': { en: 'HTTP in Path', ar: 'HTTP في المسار', category: 'url' },
    'https_token': { en: 'HTTPS Token', ar: 'رمز HTTPS', category: 'url' },
    'ratio_digits_url': { en: 'Digit Ratio (URL)', ar: 'نسبة الأرقام (رابط)', category: 'url' },
    'ratio_digits_host': { en: 'Digit Ratio (Host)', ar: 'نسبة الأرقام (مضيف)', category: 'url' },
    'punycode': { en: 'Punycode Used', ar: 'استخدام Punycode', category: 'url' },
    'port': { en: 'Non-Standard Port', ar: 'منفذ غير قياسي', category: 'url' },
    'tld_in_path': { en: 'TLD in Path', ar: 'نطاق علوي في المسار', category: 'url' },
    'tld_in_subdomain': { en: 'TLD in Subdomain', ar: 'نطاق علوي فرعي', category: 'url' },
    'abnormal_subdomain': { en: 'Abnormal Subdomain', ar: 'نطاق فرعي غير طبيعي', category: 'url' },
    'nb_subdomains': { en: 'Subdomain Count', ar: 'عدد النطاقات الفرعية', category: 'url' },
    'prefix_suffix': { en: 'Prefix-Suffix (-)', ar: 'بادئة-لاحقة (-)', category: 'url' },
    'random_domain': { en: 'Random Domain', ar: 'نطاق عشوائي', category: 'url' },
    'shortening_service': { en: 'URL Shortener', ar: 'خدمة اختصار', category: 'url' },
    'path_extension': { en: 'Path Extension', ar: 'امتداد المسار', category: 'url' },
    'nb_redirection': { en: 'Redirections', ar: 'عدد التحويلات', category: 'url' },
    'nb_external_redirection': { en: 'External Redirections', ar: 'تحويلات خارجية', category: 'url' },
    // Word analysis
    'length_words_raw': { en: 'Word Count', ar: 'عدد الكلمات', category: 'url' },
    'char_repeat': { en: 'Char Repeat', ar: 'تكرار الأحرف', category: 'url' },
    'shortest_words_raw': { en: 'Shortest Word', ar: 'أقصر كلمة', category: 'url' },
    'shortest_word_host': { en: 'Shortest Word (Host)', ar: 'أقصر كلمة (مضيف)', category: 'url' },
    'shortest_word_path': { en: 'Shortest Word (Path)', ar: 'أقصر كلمة (مسار)', category: 'url' },
    'longest_words_raw': { en: 'Longest Word', ar: 'أطول كلمة', category: 'url' },
    'longest_word_host': { en: 'Longest Word (Host)', ar: 'أطول كلمة (مضيف)', category: 'url' },
    'longest_word_path': { en: 'Longest Word (Path)', ar: 'أطول كلمة (مسار)', category: 'url' },
    'avg_words_raw': { en: 'Avg Word Length', ar: 'متوسط طول الكلمات', category: 'url' },
    'avg_word_host': { en: 'Avg Word (Host)', ar: 'متوسط (مضيف)', category: 'url' },
    'avg_word_path': { en: 'Avg Word (Path)', ar: 'متوسط (مسار)', category: 'url' },
    'phish_hints': { en: 'Phishing Keywords', ar: 'كلمات تصيد', category: 'url' },
    'domain_in_brand': { en: 'Domain in Brand', ar: 'نطاق في علامة تجارية', category: 'url' },
    'brand_in_subdomain': { en: 'Brand in Subdomain', ar: 'علامة تجارية في نطاق فرعي', category: 'url' },
    'brand_in_path': { en: 'Brand in Path', ar: 'علامة تجارية في المسار', category: 'url' },
    'suspecious_tld': { en: 'Suspicious TLD', ar: 'نطاق علوي مشبوه', category: 'url' },

    // Security
    'statistical_report': { en: 'PhishTank Report', ar: 'تقرير PhishTank', category: 'security' },
    'login_form': { en: 'Login Form', ar: 'نموذج تسجيل دخول', category: 'security' },
    'external_favicon': { en: 'External Favicon', ar: 'أيقونة خارجية', category: 'security' },
    'sfh': { en: 'Form Handler (SFH)', ar: 'معالج النموذج', category: 'security' },
    'iframe': { en: 'Hidden iFrame', ar: 'إطار مخفي', category: 'security' },
    'popup_window': { en: 'Popup Window', ar: 'نافذة منبثقة', category: 'security' },
    'safe_anchor': { en: 'Safe Anchors', ar: 'روابط آمنة', category: 'security' },
    'onmouseover': { en: 'OnMouseOver Event', ar: 'حدث تمرير الفأرة', category: 'security' },
    'right_clic': { en: 'Right-Click Disabled', ar: 'تعطيل النقر الأيمن', category: 'security' },
    'empty_title': { en: 'Empty Title', ar: 'عنوان فارغ', category: 'security' },
    'domain_in_title': { en: 'Domain in Title', ar: 'النطاق في العنوان', category: 'security' },
    'domain_with_copyright': { en: 'Domain with ©', ar: 'النطاق مع ©', category: 'security' },

    // Content
    'nb_hyperlinks': { en: 'Total Hyperlinks', ar: 'إجمالي الروابط', category: 'content' },
    'ratio_intHyperlinks': { en: 'Internal Links Ratio', ar: 'نسبة الروابط الداخلية', category: 'content' },
    'ratio_extHyperlinks': { en: 'External Links Ratio', ar: 'نسبة الروابط الخارجية', category: 'content' },
    'ratio_nullHyperlinks': { en: 'Null Links Ratio', ar: 'نسبة الروابط الفارغة', category: 'content' },
    'nb_extCSS': { en: 'External CSS Files', ar: 'ملفات CSS خارجية', category: 'content' },
    'ratio_intRedirection': { en: 'Internal Redirect Ratio', ar: 'نسبة التحويل الداخلي', category: 'content' },
    'ratio_extRedirection': { en: 'External Redirect Ratio', ar: 'نسبة التحويل الخارجي', category: 'content' },
    'ratio_intErrors': { en: 'Internal Error Ratio', ar: 'نسبة الأخطاء الداخلية', category: 'content' },
    'ratio_extErrors': { en: 'External Error Ratio', ar: 'نسبة الأخطاء الخارجية', category: 'content' },
    'ratio_intMedia': { en: 'Internal Media Ratio', ar: 'نسبة الوسائط الداخلية', category: 'content' },
    'ratio_extMedia': { en: 'External Media Ratio', ar: 'نسبة الوسائط الخارجية', category: 'content' },

    // Domain & Reputation
    'whois_registered_domain': { en: 'WHOIS Registered', ar: 'مسجل في WHOIS', category: 'reputation' },
    'domain_registration_length': { en: 'Registration Length', ar: 'مدة التسجيل', category: 'reputation' },
    'domain_age': { en: 'Domain Age', ar: 'عمر النطاق', category: 'reputation' },
    'web_traffic': { en: 'Web Traffic', ar: 'حركة المرور', category: 'reputation' },
    'dns_record': { en: 'DNS Record', ar: 'سجل DNS', category: 'reputation' },
    'google_index': { en: 'Google Indexed', ar: 'مفهرس في جوجل', category: 'reputation' },
    'page_rank': { en: 'Page Rank', ar: 'ترتيب الصفحة', category: 'reputation' },

    // Text Analysis Features
    'word_count': { en: 'Word Count', ar: 'عدد الكلمات', category: 'text' },
    'keyword_count': { en: 'Suspicious Keywords', ar: 'كلمات مشبوهة', category: 'text' },
    'url_count': { en: 'URLs Found', ar: 'روابط موجودة', category: 'text' },
    'has_money_mention': { en: 'Money Mention', ar: 'ذكر مالي', category: 'text' },
    'has_personal_info_request': { en: 'Personal Info Request', ar: 'طلب بيانات شخصية', category: 'text' },
    'urgency_indicators': { en: 'Urgency Cues', ar: 'مؤشرات استعجال', category: 'text' },
    'is_phishing': { en: 'Is Phishing', ar: 'تصيد احتيالي', category: 'text' },
    'confidence': { en: 'Model Confidence', ar: 'ثقة النموذج', category: 'text' },
    'has_https': { en: 'Uses HTTPS', ar: 'يستخدم HTTPS', category: 'security' },
    'has_ip': { en: 'Has IP Address', ar: 'يحتوي IP', category: 'security' },
    'suspicious_chars': { en: 'Suspicious Characters', ar: 'أحرف مشبوهة', category: 'security' },
  };

  // Category metadata with icons and colors
  const featureCategories: Record<string, { en: string; ar: string; icon: React.ReactNode; color: string }> = {
    'url': { en: 'URL Structure', ar: 'بنية الرابط', icon: <LinkIcon className="h-4 w-4" />, color: 'blue' },
    'security': { en: 'Security Indicators', ar: 'مؤشرات الأمان', icon: <Shield className="h-4 w-4" />, color: 'red' },
    'content': { en: 'Page Content', ar: 'محتوى الصفحة', icon: <FileCode className="h-4 w-4" />, color: 'purple' },
    'reputation': { en: 'Domain & Reputation', ar: 'النطاق والسمعة', icon: <Globe className="h-4 w-4" />, color: 'green' },
    'text': { en: 'Text Analysis', ar: 'تحليل النص', icon: <FileText className="h-4 w-4" />, color: 'amber' },
  };

  // Convert raw features into human-readable security insights
  const generateSecurityInsights = (features: Record<string, any>) => {
    const insights: { level: 'danger' | 'warning' | 'safe'; en: string; ar: string }[] = [];
    const f = features;
    // Danger signals
    if (f.ip) insights.push({ level: 'danger', en: 'Uses an IP address instead of a domain name — legitimate sites don\'t do this', ar: 'يستخدم عنوان IP بدلاً من اسم نطاق — المواقع الشرعية لا تفعل ذلك' });
    if (f.prefix_suffix) insights.push({ level: 'danger', en: 'Hyphen in domain name — common trick to mimic official sites (e.g. paypal-secure.com)', ar: 'شرطة في اسم النطاق — أسلوب شائع لتقليد المواقع الرسمية' });
    if (f.suspecious_tld) insights.push({ level: 'danger', en: 'Suspicious top-level domain (.tk, .ml, .cf) — commonly used by attackers because they\'re free', ar: 'نطاق علوي مشبوه (.tk, .ml) — يستخدمه المهاجمون لأنه مجاني' });
    if (f.random_domain) insights.push({ level: 'danger', en: 'Domain appears randomly generated — not a real company name', ar: 'النطاق يبدو عشوائياً — ليس اسم شركة حقيقية' });
    if (f.shortening_service) insights.push({ level: 'danger', en: 'Uses a URL shortening service — hides the real destination', ar: 'يستخدم خدمة اختصار روابط — يخفي الوجهة الحقيقية' });
    if (f.login_form) insights.push({ level: 'danger', en: 'Contains a login form — may be trying to steal your credentials', ar: 'يحتوي على نموذج تسجيل دخول — قد يحاول سرقة بياناتك' });
    if (f.iframe) insights.push({ level: 'danger', en: 'Contains hidden iFrame — technique used to load malicious content invisibly', ar: 'يحتوي على إطار مخفي — تقنية لتحميل محتوى خبيث بشكل غير مرئي' });
    if (f.right_clic) insights.push({ level: 'danger', en: 'Right-click disabled — hides the real URL from inspection', ar: 'تعطيل النقر الأيمن — يمنعك من فحص الرابط الحقيقي' });
    if (f.onmouseover) insights.push({ level: 'danger', en: 'Link changes on hover — shows a different URL than where it actually goes', ar: 'الرابط يتغير عند التمرير — يعرض رابطاً مختلفاً عن الوجهة الحقيقية' });
    if (f.external_favicon) insights.push({ level: 'danger', en: 'Favicon loaded from external site — impersonating another brand', ar: 'الأيقونة محملة من موقع خارجي — ينتحل هوية علامة تجارية أخرى' });
    if (f.brand_in_subdomain) insights.push({ level: 'danger', en: 'Brand name used in subdomain — common phishing trick (e.g. paypal.evil.com)', ar: 'اسم علامة تجارية في النطاق الفرعي — أسلوب تصيد شائع' });
    if (f.brand_in_path) insights.push({ level: 'danger', en: 'Brand name in URL path — trying to look legitimate', ar: 'اسم علامة تجارية في مسار الرابط — يحاول الظهور بمظهر شرعي' });
    if (f.popup_window) insights.push({ level: 'danger', en: 'Opens popup windows — may be trying to capture input', ar: 'يفتح نوافذ منبثقة — قد يحاول التقاط بياناتك' });
    if (f.sfh) insights.push({ level: 'danger', en: 'Form submits data to a different domain — your data goes to the attacker', ar: 'النموذج يرسل البيانات لنطاق مختلف — بياناتك تذهب للمهاجم' });
    if ((f.phish_hints || 0) > 0) insights.push({ level: 'danger', en: `Contains ${f.phish_hints} phishing keywords (login, verify, secure, account...)`, ar: `يحتوي على ${f.phish_hints} كلمات تصيد (تسجيل، تحقق، آمن، حساب...)` });
    if (f.http_in_path) insights.push({ level: 'danger', en: 'HTTP embedded in URL path — redirection trick to confuse users', ar: 'HTTP مدمج في المسار — خدعة تحويل لإرباك المستخدم' });
    // Warning signals
    if (f.empty_title) insights.push({ level: 'warning', en: 'Page has no title — unusual for legitimate websites', ar: 'الصفحة بدون عنوان — غير معتاد للمواقع الشرعية' });
    if ((f.nb_subdomains || 0) > 3) insights.push({ level: 'warning', en: `Excessive subdomains (${f.nb_subdomains}) — used to hide the real domain`, ar: `عدد مفرط من النطاقات الفرعية (${f.nb_subdomains}) — لإخفاء النطاق الحقيقي` });
    if (f.punycode) insights.push({ level: 'warning', en: 'Uses Punycode encoding — can make URLs look like legitimate domains', ar: 'يستخدم ترميز Punycode — يمكن أن يجعل الرابط يبدو شرعياً' });
    if (f.port) insights.push({ level: 'warning', en: 'Uses a non-standard port — legitimate sites rarely do this', ar: 'يستخدم منفذ غير قياسي — المواقع الشرعية نادراً ما تفعل ذلك' });
    if (f.tld_in_subdomain) insights.push({ level: 'warning', en: 'TLD appears in subdomain — possible domain trick', ar: 'نطاق علوي في النطاق الفرعي — خدعة نطاق محتملة' });
    if ((f.nb_redirection || 0) > 2) insights.push({ level: 'warning', en: `Multiple redirections (${f.nb_redirection}) — hiding the final destination`, ar: `تحويلات متعددة (${f.nb_redirection}) — إخفاء الوجهة النهائية` });
    if ((f.nb_external_redirection || 0) > 0) insights.push({ level: 'warning', en: 'External redirections detected — sends you to a different site', ar: 'تحويلات خارجية — يرسلك لموقع مختلف' });
    if (f.abnormal_subdomain) insights.push({ level: 'warning', en: 'Abnormal subdomain structure', ar: 'بنية نطاق فرعي غير طبيعية' });
    if ((f.domain_age || Infinity) < 30 && f.domain_age !== undefined) insights.push({ level: 'warning', en: `Very new domain (${f.domain_age} days old) — phishing sites are usually brand new`, ar: `نطاق جديد جداً (${f.domain_age} يوم) — مواقع التصيد عادةً جديدة` });
    if (f.statistical_report) insights.push({ level: 'warning', en: 'Appears in PhishTank statistical reports', ar: 'يظهر في تقارير PhishTank الإحصائية' });
    // Safe signals
    if (f.https_token) insights.push({ level: 'safe', en: 'Uses HTTPS — connection is encrypted', ar: 'يستخدم HTTPS — الاتصال مشفر' });
    if (f.google_index) insights.push({ level: 'safe', en: 'Indexed by Google — search engines recognize this site', ar: 'مفهرس في Google — محركات البحث تعرف هذا الموقع' });
    if (f.whois_registered_domain) insights.push({ level: 'safe', en: 'Registered in WHOIS — domain ownership is public', ar: 'مسجل في WHOIS — ملكية النطاق علنية' });
    if (f.dns_record) insights.push({ level: 'safe', en: 'Has DNS records — properly configured domain', ar: 'لديه سجلات DNS — نطاق مُعد بشكل صحيح' });
    if (f.domain_in_title) insights.push({ level: 'safe', en: 'Domain name appears in page title — consistent identity', ar: 'اسم النطاق يظهر في عنوان الصفحة — هوية متسقة' });
    if ((f.domain_age || 0) > 365) insights.push({ level: 'safe', en: `Established domain (${Math.round(f.domain_age / 365)}+ years) — older domains are more trustworthy`, ar: `نطاق قديم (${Math.round(f.domain_age / 365)}+ سنة) — النطاقات الأقدم أكثر موثوقية` });
    if ((f.page_rank || 0) > 0) insights.push({ level: 'safe', en: 'Has page rank — indicates web authority', ar: 'لديه ترتيب صفحة — يشير لسلطة على الويب' });
    if (f.safe_anchor && f.safe_anchor > 0.5) insights.push({ level: 'safe', en: 'Most links point to safe anchors', ar: 'معظم الروابط تشير لوجهات آمنة' });
    // Text analysis insights
    if (f.has_money_mention) insights.push({ level: 'warning', en: 'Mentions money or financial rewards — common bait tactic', ar: 'يذكر أموالاً أو مكافآت مالية — أسلوب إغراء شائع' });
    if (f.has_personal_info_request) insights.push({ level: 'danger', en: 'Requests personal information — legitimate organizations rarely ask via message', ar: 'يطلب بيانات شخصية — المؤسسات الشرعية نادراً ما تطلب ذلك عبر رسالة' });
    if ((f.urgency_indicators || 0) > 0) insights.push({ level: 'danger', en: `Contains ${f.urgency_indicators} urgency cues — pressuring you to act fast without thinking`, ar: `يحتوي على ${f.urgency_indicators} مؤشرات استعجال — يضغط عليك للتصرف بسرعة دون تفكير` });
    if ((f.keyword_count || 0) > 2) insights.push({ level: 'warning', en: `${f.keyword_count} suspicious keywords detected`, ar: `${f.keyword_count} كلمات مشبوهة مكتشفة` });
    // Sort: danger first, then warning, then safe
    insights.sort((a, b) => { const order = { danger: 0, warning: 1, safe: 2 }; return order[a.level] - order[b.level]; });
    return insights;
  };

  const getFeatureLabel = (key: string) => {
    return featureLabels[key]?.[language] || key.replace(/_/g, ' ');
  };

  const getFeatureRiskColor = (key: string, value: any): string => {
    // Dangerous indicators (red when value > 0 or true)
    const dangerousWhenPositive = ['ip', 'punycode', 'port', 'abnormal_subdomain', 'random_domain',
      'shortening_service', 'login_form', 'external_favicon', 'iframe', 'popup_window',
      'onmouseover', 'right_clic', 'empty_title', 'http_in_path', 'prefix_suffix',
      'suspecious_tld', 'tld_in_path', 'tld_in_subdomain', 'sfh', 'phish_hints',
      'brand_in_subdomain', 'brand_in_path', 'is_phishing', 'has_money_mention',
      'has_personal_info_request', 'nb_external_redirection'];
    // Safe indicators (green when value > 0 or true)
    const safeWhenPositive = ['https_token', 'domain_in_title', 'whois_registered_domain',
      'dns_record', 'google_index', 'safe_anchor', 'domain_with_copyright', 'domain_in_brand', 'has_https'];

    const numVal = typeof value === 'boolean' ? (value ? 1 : 0) : Number(value);
    if (dangerousWhenPositive.includes(key) && numVal > 0) return 'text-red-600 dark:text-red-400';
    if (safeWhenPositive.includes(key) && numVal > 0) return 'text-green-600 dark:text-green-400';
    return 'text-slate-800 dark:text-white';
  };

  const formatFeatureValue = (key: string, value: any): React.ReactNode => {
    if (typeof value === 'boolean') {
      return value
        ? <span className="inline-flex items-center gap-1"><CheckCircle className="h-3.5 w-3.5 text-green-500" />{language === 'ar' ? 'نعم' : 'Yes'}</span>
        : <span className="inline-flex items-center gap-1"><XCircle className="h-3.5 w-3.5 text-red-400" />{language === 'ar' ? 'لا' : 'No'}</span>;
    }
    if (typeof value === 'number') {
      if (key.startsWith('ratio_') || key === 'confidence') return (value * 100).toFixed(1) + '%';
      if (Number.isInteger(value)) return value.toString();
      return value.toFixed(2);
    }
    if (Array.isArray(value)) return value.length > 0 ? value.join(', ') : '-';
    return String(value);
  };

  return (
    <div className="max-w-4xl mx-auto px-4 py-12">
      <div className="text-center mb-10">
        <h1 className="text-3xl font-bold text-slate-900 dark:text-white mb-2">{t('analyze_title')}</h1>
        <p className="text-gray-600 dark:text-slate-400">{t('analyze_subtitle')}</p>
      </div>

      <div className="bg-white dark:bg-slate-800 rounded-xl shadow-xl border border-gray-200 dark:border-slate-700 overflow-hidden transition-colors duration-300">
        {/* Tabs */}
        <div className="flex border-b border-gray-200 dark:border-slate-700">
          <button
            onClick={() => { setInputType('URL'); setResult(null); setInputValue(''); setError(null); }}
            className={`flex-1 py-4 text-center font-medium transition-colors flex items-center justify-center gap-2 ${inputType === 'URL' ? 'bg-gray-50 dark:bg-slate-700 text-blue-600 dark:text-blue-400' : 'text-gray-500 dark:text-slate-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-50 dark:hover:bg-slate-750'}`}
          >
            <LinkIcon className="h-4 w-4" /> {t('tab_url')}
          </button>
          <button
            onClick={() => { setInputType('Text'); setResult(null); setInputValue(''); setError(null); }}
            className={`flex-1 py-4 text-center font-medium transition-colors flex items-center justify-center gap-2 ${inputType === 'Text' ? 'bg-gray-50 dark:bg-slate-700 text-blue-600 dark:text-blue-400' : 'text-gray-500 dark:text-slate-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-50 dark:hover:bg-slate-750'}`}
          >
            <FileText className="h-4 w-4" /> {t('tab_text')}
          </button>
        </div>

        {/* Input Area */}
        <div className="p-8">
          <div className="mb-4">
            <label className="block text-sm font-medium text-gray-700 dark:text-slate-300 mb-2">
              {inputType === 'URL' ? t('input_url_label') : t('input_text_label')}
            </label>
            <div className="relative">
              <textarea
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
                placeholder={inputType === 'URL' ? 'https://example.com/login...' : 'Dear user, your account has been compromised...'}
                className="w-full h-32 bg-white dark:bg-slate-900 border border-gray-300 dark:border-slate-600 rounded-lg p-4 text-slate-900 dark:text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all resize-none"
              />
            </div>
          </div>

          {/* Quick Test Buttons */}
          <div className="flex flex-wrap gap-2 mb-6">
            <span className="text-sm text-gray-500 dark:text-slate-400">
              {language === 'ar' ? 'اختبار سريع:' : 'Quick test:'}
            </span>
            {inputType === 'URL' ? (
              <>
                <button
                  onClick={() => setInputValue(testExamples.safeURL)}
                  className="px-3 py-1 text-xs bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400 rounded-full hover:bg-green-200 dark:hover:bg-green-500/30 transition-colors inline-flex items-center gap-1"
                >
                  <CheckCircle className="h-3 w-3" /> {language === 'ar' ? 'رابط آمن' : 'Safe URL'}
                </button>
                <button
                  onClick={() => setInputValue(testExamples.phishingURL)}
                  className="px-3 py-1 text-xs bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400 rounded-full hover:bg-red-200 dark:hover:bg-red-500/30 transition-colors inline-flex items-center gap-1"
                >
                  <AlertTriangle className="h-3 w-3" /> {language === 'ar' ? 'رابط تصيد' : 'Phishing URL'}
                </button>
              </>
            ) : (
              <>
                <button
                  onClick={() => setInputValue(testExamples.safeText)}
                  className="px-3 py-1 text-xs bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400 rounded-full hover:bg-green-200 dark:hover:bg-green-500/30 transition-colors inline-flex items-center gap-1"
                >
                  <CheckCircle className="h-3 w-3" /> {language === 'ar' ? 'نص آمن' : 'Safe Text'}
                </button>
                <button
                  onClick={() => setInputValue(testExamples.phishingText)}
                  className="px-3 py-1 text-xs bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400 rounded-full hover:bg-red-200 dark:hover:bg-red-500/30 transition-colors inline-flex items-center gap-1"
                >
                  <AlertTriangle className="h-3 w-3" /> {language === 'ar' ? 'نص تصيد' : 'Phishing Text'}
                </button>
              </>
            )}
          </div>

          <button
            onClick={handleAnalyze}
            disabled={loading || !inputValue.trim()}
            className="w-full bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-bold py-3 px-6 rounded-lg transition-all flex items-center justify-center gap-2"
          >
            {loading ? <Loader2 className="h-5 w-5 animate-spin" /> : <Search className="h-5 w-5" />}
            {loading ? t('btn_analyzing') : t('btn_scan')}
          </button>
        </div>
      </div>

      {/* Error Message */}
      {error && (
        <div className="mt-6 p-4 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-xl text-red-700 dark:text-red-400">
          <div className="flex items-center gap-2">
            <XCircle className="h-5 w-5" />
            <span>{error}</span>
          </div>
        </div>
      )}

      {/* Results Section */}
      {result && (
        <div className="mt-8 animate-fade-in-up space-y-4">
          {/* Main Result Card */}
          <div className={`p-6 rounded-xl border ${getStatusColor(result.classification)} bg-white dark:bg-slate-800 shadow-lg`}>
            <div className="flex flex-col md:flex-row gap-6 items-start">
              <div className="shrink-0 p-4 bg-gray-50 dark:bg-slate-900 rounded-full border border-gray-200 dark:border-slate-700 self-center md:self-start">
                {getStatusIcon(result.classification)}
              </div>
              <div className="flex-grow space-y-4">
                <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-2">
                  <div>
                    <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-3">
                      {language === 'ar' ? 'النتيجة:' : 'Result:'} <span className={
                        result.classification === RiskLevel.Safe ? 'text-green-600 dark:text-green-400' :
                          result.classification === RiskLevel.Medium ? 'text-yellow-600 dark:text-yellow-400' : 'text-red-600 dark:text-red-400'
                      }>{getTranslatedRisk(result.classification)}</span>
                    </h2>
                    <p className="text-sm text-gray-500 dark:text-slate-400 mt-1">
                      {t('lbl_severity')}: <span className="font-semibold text-slate-800 dark:text-white">{translateSeverity(result.severity)}</span>
                    </p>
                  </div>
                  <span className="text-xs text-gray-500 dark:text-slate-500 bg-gray-100 dark:bg-slate-900 px-3 py-1 rounded-full border border-gray-200 dark:border-slate-700">
                    {new Date(result.timestamp).toLocaleString(language === 'ar' ? 'ar-EG' : 'en-US')}
                  </span>
                </div>

                {/* Confidence Bar */}
                <div className="bg-gray-50 dark:bg-slate-900/50 p-4 rounded-lg border border-gray-200 dark:border-slate-700/50">
                  <div className="flex justify-between items-center mb-2">
                    <h3 className="text-sm font-semibold text-gray-700 dark:text-slate-300 uppercase tracking-wider">
                      {language === 'ar' ? 'نسبة الثقة' : 'Confidence Score'}
                    </h3>
                    <span className={`text-lg font-bold ${result.confidence >= 80 ? 'text-green-600 dark:text-green-400' :
                      result.confidence >= 50 ? 'text-yellow-600 dark:text-yellow-400' : 'text-red-600 dark:text-red-400'
                      }`}>{result.confidence?.toFixed(1)}%</span>
                  </div>
                  <div className="w-full bg-gray-200 dark:bg-slate-700 rounded-full h-3">
                    <div
                      className={`h-3 rounded-full transition-all duration-700 ${result.classification === RiskLevel.Safe ? 'bg-green-500' :
                        result.classification === RiskLevel.Medium ? 'bg-yellow-500' : 'bg-red-500'
                        }`}
                      style={{ width: `${Math.min(result.confidence || 0, 100)}%` }}
                    />
                  </div>
                </div>

                {/* Explanation */}
                <div className="bg-gray-50 dark:bg-slate-900/50 p-4 rounded-lg border border-gray-200 dark:border-slate-700/50">
                  <h3 className="text-sm font-semibold text-gray-700 dark:text-slate-300 uppercase tracking-wider mb-2">{t('lbl_explanation')}</h3>
                  <p className="text-gray-700 dark:text-slate-300 leading-relaxed">{result.explanation}</p>
                </div>

                {/* Recommendations as List */}
                {result.recommendations && result.recommendations.length > 0 && (
                  <div className="bg-gray-50 dark:bg-slate-900/50 p-4 rounded-lg border border-gray-200 dark:border-slate-700/50">
                    <h3 className="text-sm font-semibold text-gray-700 dark:text-slate-300 uppercase tracking-wider mb-2">{t('lbl_recommendation')}</h3>
                    <ul className="space-y-2">
                      {result.recommendations.map((rec, index) => (
                        <li key={index} className="flex items-start gap-2 text-gray-700 dark:text-slate-300">
                          <span className="text-blue-500 mt-0.5">•</span>
                          <span>{rec}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Report Incorrect Result Button */}
          {inputType === 'URL' && (
            <div className="bg-white dark:bg-slate-800 rounded-xl shadow-lg border border-gray-200 dark:border-slate-700 p-4">
              {reportSent ? (
                <div className="flex items-center justify-center gap-2 text-green-600 dark:text-green-400 py-2">
                  <CheckCircle className="h-5 w-5" />
                  <span className="font-medium">
                    {language === 'ar' ? 'شكراً! تم إرسال ملاحظتك وستساهم في تحسين النموذج.' : 'Thank you! Your feedback has been submitted and will help improve the model.'}
                  </span>
                </div>
              ) : (
                <button
                  onClick={handleReport}
                  disabled={reportLoading}
                  className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg border-2 border-dashed border-amber-300 dark:border-amber-500/40 text-amber-700 dark:text-amber-400 hover:bg-amber-50 dark:hover:bg-amber-500/10 transition-colors font-medium"
                >
                  {reportLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Flag className="h-4 w-4" />}
                  {language === 'ar'
                    ? `النتيجة غير صحيحة؟ أبلغ أن هذا الرابط ${result.classification === RiskLevel.Safe ? 'تصيد' : 'آمن'}`
                    : `Wrong result? Report this URL as ${result.classification === RiskLevel.Safe ? 'Phishing' : 'Safe'}`
                  }
                </button>
              )}
            </div>
          )}

          {/* Verification Sources (URL analysis only) */}
          {result.verificationSources && result.verificationSources.length > 0 && (
            <div className="bg-white dark:bg-slate-800 rounded-xl shadow-lg border border-gray-200 dark:border-slate-700 p-6">
              <h3 className="text-sm font-semibold text-gray-700 dark:text-slate-300 uppercase tracking-wider mb-4">
                {language === 'ar' ? `مصادر التحقق (${result.sources_checked || 0} مصادر، ${result.sources_flagged || 0} تنبيهات)` :
                  `Verification Sources (${result.sources_checked || 0} checked, ${result.sources_flagged || 0} flagged)`}
              </h3>
              <div className="grid gap-3">
                {result.verificationSources.map((source, index) => (
                  <div key={index} className={`flex items-center justify-between p-3 rounded-lg border ${source.is_phishing ? 'bg-red-50 dark:bg-red-500/10 border-red-200 dark:border-red-500/20' : 'bg-green-50 dark:bg-green-500/10 border-green-200 dark:border-green-500/20'
                    }`}>
                    <div className="flex items-center gap-3">
                      {source.is_phishing ?
                        <XCircle className="h-5 w-5 text-red-500" /> :
                        <CheckCircle className="h-5 w-5 text-green-500" />
                      }
                      <span className="font-medium text-slate-800 dark:text-white">{source.name}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      {source.confidence !== undefined && (
                        <span className="text-sm text-gray-600 dark:text-slate-400">{source.confidence.toFixed(1)}%</span>
                      )}
                      <span className={`text-xs px-2 py-1 rounded-full font-medium ${source.is_phishing ? 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400' : 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400'
                        }`}>
                        {source.is_phishing ? (language === 'ar' ? 'تصيد' : 'Phishing') : (language === 'ar' ? 'آمن' : 'Safe')}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Security Insights — Human-readable alerts */}
          {result.features && Object.keys(result.features).length > 0 && (() => {
            const insights = generateSecurityInsights(result.features);
            const dangerCount = insights.filter(i => i.level === 'danger').length;
            const warningCount = insights.filter(i => i.level === 'warning').length;
            const safeCount = insights.filter(i => i.level === 'safe').length;

            // Group features by category for technical details
            const grouped: Record<string, [string, any][]> = {};
            Object.entries(result.features).forEach(([key, value]) => {
              const cat = featureLabels[key]?.category || 'other';
              if (!grouped[cat]) grouped[cat] = [];
              grouped[cat].push([key, value]);
            });
            const categoryOrder = ['security', 'reputation', 'url', 'content', 'text'];
            const sortedCats = categoryOrder.filter(c => grouped[c] && grouped[c].length > 0);
            if (grouped['other'] && grouped['other'].length > 0) sortedCats.push('other');

            return (
              <>
                {/* Security Insights */}
                {insights.length > 0 && (
                  <div className="bg-white dark:bg-slate-800 rounded-xl shadow-lg border border-gray-200 dark:border-slate-700 p-6">
                    <h3 className="text-sm font-semibold text-gray-700 dark:text-slate-300 uppercase tracking-wider mb-1">
                      {language === 'ar' ? 'تنبيهات أمنية' : 'Security Insights'}
                    </h3>
                    <p className="text-xs text-gray-500 dark:text-slate-500 mb-4">
                      {language === 'ar'
                        ? `${dangerCount} خطير · ${warningCount} تحذير · ${safeCount} إيجابي`
                        : `${dangerCount} critical · ${warningCount} warnings · ${safeCount} positive`}
                    </p>
                    <div className="space-y-2">
                      {insights.map((insight, idx) => (
                        <div key={idx} className={`flex items-start gap-3 p-3 rounded-lg border ${insight.level === 'danger' ? 'bg-red-50 dark:bg-red-500/5 border-red-200 dark:border-red-500/20' :
                            insight.level === 'warning' ? 'bg-amber-50 dark:bg-amber-500/5 border-amber-200 dark:border-amber-500/20' :
                              'bg-green-50 dark:bg-green-500/5 border-green-200 dark:border-green-500/20'
                          }`}>
                          <span className="mt-0.5 shrink-0">
                            {insight.level === 'danger' ? <XCircle className="h-5 w-5 text-red-500" /> :
                              insight.level === 'warning' ? <AlertTriangle className="h-5 w-5 text-amber-500" /> :
                                <CheckCircle className="h-5 w-5 text-green-500" />}
                          </span>
                          <span className={`text-sm leading-relaxed ${insight.level === 'danger' ? 'text-red-800 dark:text-red-300' :
                              insight.level === 'warning' ? 'text-amber-800 dark:text-amber-300' :
                                'text-green-800 dark:text-green-300'
                            }`}>
                            {insight[language as 'en' | 'ar']}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Technical Details — collapsed for security experts */}
                <div className="bg-white dark:bg-slate-800 rounded-xl shadow-lg border border-gray-200 dark:border-slate-700 overflow-hidden">
                  <button
                    onClick={() => toggleCategory('_technical')}
                    className="w-full flex items-center justify-between p-4 hover:bg-gray-50 dark:hover:bg-slate-700/50 transition-colors"
                  >
                    <div className="flex items-center gap-2">
                      <BarChart3 className="h-4 w-4 text-gray-500" />
                      <span className="text-sm font-semibold text-gray-700 dark:text-slate-300 uppercase tracking-wider">
                        {language === 'ar' ? `التفاصيل الفنية (${Object.keys(result.features).length} خاصية)` : `Technical Details (${Object.keys(result.features).length} features)`}
                      </span>
                      <span className="text-xs text-gray-400 dark:text-slate-500">
                        {language === 'ar' ? '— لخبراء الأمن' : '— for security experts'}
                      </span>
                    </div>
                    {expandedCategories['_technical']
                      ? <ChevronUp className="h-4 w-4 text-gray-400" />
                      : <ChevronDown className="h-4 w-4 text-gray-400" />}
                  </button>
                  {expandedCategories['_technical'] && (
                    <div className="p-4 pt-0 space-y-3">
                      {sortedCats.map(cat => {
                        const items = grouped[cat];
                        const meta = featureCategories[cat] || { en: cat, ar: cat, icon: <BarChart3 className="h-4 w-4" />, color: 'gray' };
                        return (
                          <div key={cat} className="border border-gray-200 dark:border-slate-700 rounded-lg overflow-hidden">
                            <button
                              onClick={() => toggleCategory(cat)}
                              className="w-full flex items-center justify-between p-3 bg-gray-50 dark:bg-slate-900/50 hover:bg-gray-100 dark:hover:bg-slate-700/50 transition-colors"
                            >
                              <div className="flex items-center gap-2">
                                <span className="text-base flex items-center">{meta.icon}</span>
                                <span className="font-medium text-sm text-slate-800 dark:text-white">{meta[language as 'en' | 'ar']}</span>
                                <span className="text-xs bg-gray-200 dark:bg-slate-700 text-gray-600 dark:text-slate-400 px-2 py-0.5 rounded-full">{items.length}</span>
                              </div>
                              {expandedCategories[cat] ? <ChevronUp className="h-4 w-4 text-gray-400" /> : <ChevronDown className="h-4 w-4 text-gray-400" />}
                            </button>
                            {expandedCategories[cat] && (
                              <div className="p-3 grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-2">
                                {items.map(([key, value]) => (
                                  <div key={key} className="bg-white dark:bg-slate-800 p-2.5 rounded-lg border border-gray-100 dark:border-slate-700/50">
                                    <p className="text-xs text-gray-500 dark:text-slate-400 truncate" title={key}>{getFeatureLabel(key)}</p>
                                    <p className={`text-sm font-semibold mt-0.5 ${getFeatureRiskColor(key, value)}`}>{formatFeatureValue(key, value)}</p>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </>
            );
          })()}
        </div>
      )}
    </div>
  );
};

export default Analysis;