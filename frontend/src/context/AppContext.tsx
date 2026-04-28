import React, { createContext, useContext, useState, useEffect } from 'react';

type Language = 'en' | 'ar';
type Theme = 'dark' | 'light';

interface AppContextType {
  language: Language;
  theme: Theme;
  toggleLanguage: () => void;
  toggleTheme: () => void;
  t: (key: string) => string;
}

const translations: Record<string, Record<Language, string>> = {
  'home': { en: 'Home', ar: 'الرئيسية' },
  'analysis': { en: 'Analysis', ar: 'التحليل' },
  'network': { en: 'Network Monitor', ar: 'مراقبة الشبكة' },
  'history': { en: 'History', ar: 'السجل' },
  'admin': { en: 'Admin', ar: 'الإدارة' },
  'login': { en: 'Login', ar: 'دخول' },
  'logout': { en: 'Logout', ar: 'خروج' },
  'footer_rights': { en: 'All rights reserved.', ar: 'جميع الحقوق محفوظة.' },
  'hero_badge': { en: 'AI-Powered Protection', ar: 'حماية مدعومة بالذكاء الاصطناعي' },
  'hero_title': { en: 'Insight', ar: 'إنسايت' },
  'hero_desc': {
    en: 'An intelligent AI-based anti-deception and phishing detection system. Analyze URLs and text messages in real-time.',
    ar: 'نظام ذكي لكشف الاحتيال والتصيد الإلكتروني. قم بتحليل الروابط والرسائل النصية في الوقت الفعلي لحماية تواجدك الرقمي.'
  },
  'btn_start': { en: 'Start Analysis', ar: 'بدء التحليل' },
  'btn_monitor': { en: 'Monitor Network', ar: 'مراقبة الشبكة' },
  'analyze_title': { en: 'Threat Analysis', ar: 'تحليل التهديدات' },
  'analyze_subtitle': { en: 'Analyze URLs or text messages for phishing.', ar: 'افحص الروابط أو النصوص للكشف عن محاولات التصيد.' },
  'tab_url': { en: 'Analyze Link (URL)', ar: 'فحص رابط (URL)' },
  'tab_text': { en: 'Analyze Text / Email', ar: 'فحص نص / بريد' },
  'input_url_label': { en: 'Paste the suspicious link below:', ar: 'لصق الرابط المشبوه أدناه:' },
  'input_text_label': { en: 'Paste the message content below:', ar: 'لصق محتوى الرسالة أدناه:' },
  'btn_scan': { en: 'Scan Now', ar: 'افحص الآن' },
  'btn_analyzing': { en: 'Analyzing...', ar: 'جاري التحليل...' },
  'result_safe': { en: 'Safe', ar: 'آمن' },
  'result_medium': { en: 'Medium Risk', ar: 'خطر متوسط' },
  'result_dangerous': { en: 'Dangerous', ar: 'خطر جداً' },
  'lbl_explanation': { en: 'Explanation', ar: 'التفسير' },
  'lbl_recommendation': { en: 'Recommendation', ar: 'التوصية' },
  'lbl_severity': { en: 'Severity', ar: 'الخطورة' },
  // إصلاح #6: مفاتيح ترجمة جديدة لـ Home.tsx
  'features_label': { en: 'Capabilities', ar: 'القدرات' },
  'features_title': { en: 'Comprehensive Threat Detection', ar: 'كشف شامل للتهديدات' },
  'feature_url_title': { en: 'AI Link Analysis', ar: 'تحليل الروابط بالذكاء الاصطناعي' },
  'feature_url_desc': {
    en: 'Detects phishing patterns, cybersquatting, and malicious domains using trained XGBoost classifiers with multi-source verification.',
    ar: 'يكتشف أنماط التصيد والنطاقات الخبيثة باستخدام مصنفات XGBoost مع التحقق متعدد المصادر.'
  },
  'feature_text_title': { en: 'Content Inspection', ar: 'فحص المحتوى' },
  'feature_text_desc': {
    en: 'Analyzes emails and SMS text using NLP and Transformers to identify social engineering and urgency cues.',
    ar: 'يحلل البريد الإلكتروني والرسائل النصية باستخدام معالجة اللغة الطبيعية للكشف عن الهندسة الاجتماعية.'
  },
  'feature_network_title': { en: 'Network Monitoring', ar: 'مراقبة الشبكة' },
  'feature_network_desc': {
    en: 'Real-time traffic analysis using K-Means clustering to detect anomalies, port scans, and suspicious network behavior.',
    ar: 'تحليل حركة المرور في الوقت الفعلي باستخدام خوارزمية K-Means لاكتشاف الأنشطة المشبوهة.'
  },
  'why_title': { en: 'Why Guardio Insight?', ar: 'لماذا Guardio Insight؟' },
  'why_bilingual_title': { en: 'Bilingual Support', ar: 'دعم ثنائي اللغة' },
  'why_bilingual_desc': {
    en: 'Reports are available in both English and Arabic to serve a wider audience effectively.',
    ar: 'التقارير متاحة بالعربية والإنجليزية لخدمة جمهور أوسع.'
  },
  'why_privacy_title': { en: 'Privacy First', ar: 'الخصوصية أولاً' },
  'why_privacy_desc': {
    en: 'Your data is processed securely. We don\'t store your sensitive information longer than necessary for analysis.',
    ar: 'بياناتك تُعالج بأمان. لا نحتفظ بمعلوماتك الحساسة أكثر من اللازم.'
  },
  'why_realtime_title': { en: 'Real-time Defense', ar: 'دفاع في الوقت الفعلي' },
  'why_realtime_desc': {
    en: 'Instant analysis results help you make quick decisions before you click.',
    ar: 'نتائج تحليل فورية تساعدك على اتخاذ قرارات سريعة قبل النقر.'
  },
};

const AppContext = createContext<AppContextType | undefined>(undefined);

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  // قراءة الإعدادات من localStorage عند التحميل
  const [language, setLanguage] = useState<Language>(() => {
    const saved = localStorage.getItem('language');
    return (saved === 'ar' || saved === 'en') ? saved : 'ar'; // العربية افتراضياً
  });
  
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem('theme');
    return (saved === 'light' || saved === 'dark') ? saved : 'dark';
  });

  useEffect(() => {
    // Apply theme
    if (theme === 'dark') {
      document.documentElement.classList.add('dark');
    } else {
      document.documentElement.classList.remove('dark');
    }
    // حفظ الثيم في localStorage
    localStorage.setItem('theme', theme);
  }, [theme]);

  useEffect(() => {
    // Apply language direction
    document.documentElement.dir = language === 'ar' ? 'rtl' : 'ltr';
    document.body.dir = language === 'ar' ? 'rtl' : 'ltr';
    // حفظ اللغة في localStorage
    localStorage.setItem('language', language);
  }, [language]);

  const toggleLanguage = () => setLanguage(prev => prev === 'en' ? 'ar' : 'en');
  const toggleTheme = () => setTheme(prev => prev === 'dark' ? 'light' : 'dark');

  const t = (key: string) => translations[key]?.[language] || key;

  return (
    <AppContext.Provider value={{ language, theme, toggleLanguage, toggleTheme, t }}>
      {children}
    </AppContext.Provider>
  );
};

export const useApp = () => {
  const context = useContext(AppContext);
  if (!context) throw new Error('useApp must be used within AppProvider');
  return context;
};