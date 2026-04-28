import React, { useState, useEffect } from 'react';
import { HistoryItem, RiskLevel } from '../types';
import { FileText, Link as LinkIcon, AlertTriangle, CheckCircle, AlertOctagon, Loader2, RefreshCw } from 'lucide-react';
import { urlAPI, textAPI, authHelpers } from '../services/apiService';
import { useApp } from '../context/AppContext';

const History: React.FC = () => {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'url' | 'text'>('url');

  const { language } = useApp();

  useEffect(() => {
    loadHistory();
  }, [activeTab]);

  const loadHistory = async () => {
    if (!authHelpers.isAuthenticated()) {
      setError(language === 'ar' ? 'يرجى تسجيل الدخول لعرض السجل' : 'Please login to view history');
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);

    try {
      let data: any;

      if (activeTab === 'url') {
        data = await urlAPI.getHistory(50, 0);
      } else {
        data = await textAPI.getHistory(50, 0);
      }

      // Map API response to HistoryItem format
      // إصلاح #7: استخدام أسماء الحقول الصحيحة من to_dict() في الباك إند
      const mappedItems: HistoryItem[] = (data.analyses || []).map((item: any, index: number) => {
        let classification: RiskLevel;
        if (item.prediction === 'Phishing') {
          classification = RiskLevel.Dangerous;
        } else if (item.prediction === 'Suspicious' || (item.confidence && item.confidence < 70)) {
          classification = RiskLevel.Medium;
        } else {
          classification = RiskLevel.Safe;
        }

        return {
          // الباك إند يرجع analysis_id وليس id
          id: item.analysis_id?.toString() || index.toString(),
          classification,
          severity: item.severity || 'Medium',
          confidence: item.confidence || 0,
          explanation: item.explanation || '',
          recommendation: '',
          recommendations: [],
          timestamp: item.created_at || new Date().toISOString(),
          // URL history: حقل url، Text history: لا يوجد حقل text في to_dict
          input: item.url || item.text_preview || `[${item.text_type || 'text'}]`,
          inputType: activeTab === 'url' ? 'URL' : 'Text',
        };
      });

      setItems(mappedItems);
    } catch (err: any) {
      console.error('Error loading history:', err);
      setError(err.message || 'Failed to load history');
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <Loader2 className="h-10 w-10 text-blue-500 animate-spin" />
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto px-4 py-10">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center mb-8 gap-4">
        <h1 className="text-3xl font-bold text-slate-900 dark:text-white">
          {language === 'ar' ? 'سجل الفحوصات' : 'Scan History'}
        </h1>
        <button
          onClick={loadHistory}
          className="flex items-center gap-2 px-4 py-2 bg-gray-100 dark:bg-slate-700 text-gray-700 dark:text-slate-200 rounded-lg hover:bg-gray-200 dark:hover:bg-slate-600 transition-colors"
        >
          <RefreshCw className="h-4 w-4" />
          {language === 'ar' ? 'تحديث' : 'Refresh'}
        </button>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 mb-6">
        <button
          onClick={() => setActiveTab('url')}
          className={`px-4 py-2 rounded-lg font-medium transition-colors flex items-center gap-2 ${activeTab === 'url'
            ? 'bg-blue-600 text-white'
            : 'bg-gray-100 dark:bg-slate-700 text-gray-700 dark:text-slate-300'
            }`}
        >
          <LinkIcon className="h-4 w-4" />
          {language === 'ar' ? 'الروابط' : 'URLs'}
        </button>
        <button
          onClick={() => setActiveTab('text')}
          className={`px-4 py-2 rounded-lg font-medium transition-colors flex items-center gap-2 ${activeTab === 'text'
            ? 'bg-blue-600 text-white'
            : 'bg-gray-100 dark:bg-slate-700 text-gray-700 dark:text-slate-300'
            }`}
        >
          <FileText className="h-4 w-4" />
          {language === 'ar' ? 'النصوص' : 'Texts'}
        </button>
      </div>

      {/* Error */}
      {error && (
        <div className="mb-6 p-4 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-lg text-red-700 dark:text-red-400">
          {error}
        </div>
      )}

      {/* Empty State */}
      {items.length === 0 && !error && (
        <div className="text-center py-20 bg-white dark:bg-slate-800 rounded-xl border border-gray-200 dark:border-slate-700">
          <div className="text-gray-400 dark:text-slate-500 mb-4">
            {activeTab === 'url' ? <LinkIcon className="h-16 w-16 mx-auto" /> : <FileText className="h-16 w-16 mx-auto" />}
          </div>
          <h3 className="text-xl font-medium text-gray-600 dark:text-slate-400">
            {language === 'ar' ? 'لا يوجد سجل بعد' : 'No history yet'}
          </h3>
          <p className="text-gray-500 dark:text-slate-500 mt-2">
            {language === 'ar' ? 'ابدأ بفحص الروابط أو النصوص' : 'Start by analyzing URLs or texts'}
          </p>
        </div>
      )}

      {/* History List */}
      <div className="grid gap-4">
        {items.map((item) => (
          <div key={item.id} className="bg-white dark:bg-slate-800 rounded-lg p-6 border border-gray-200 dark:border-slate-700 shadow-sm hover:border-blue-500/30 transition-all">
            <div className="flex flex-col md:flex-row justify-between items-start gap-4">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-2 flex-wrap">
                  <span className={`px-3 py-1 rounded-full text-xs font-bold uppercase border ${item.classification === RiskLevel.Safe ? 'bg-green-50 dark:bg-green-500/10 text-green-600 dark:text-green-400 border-green-200 dark:border-green-500/20' :
                    item.classification === RiskLevel.Medium ? 'bg-yellow-50 dark:bg-yellow-500/10 text-yellow-600 dark:text-yellow-400 border-yellow-200 dark:border-yellow-500/20' :
                      'bg-red-50 dark:bg-red-500/10 text-red-600 dark:text-red-400 border-red-200 dark:border-red-500/20'
                    }`}>
                    {item.classification}
                  </span>
                  <span className="text-gray-500 dark:text-slate-500 text-sm">
                    {new Date(item.timestamp).toLocaleDateString(language === 'ar' ? 'ar-EG' : 'en-US')}
                  </span>
                  <span className="flex items-center gap-1 text-gray-400 dark:text-slate-400 text-xs bg-gray-100 dark:bg-slate-900 px-2 py-1 rounded">
                    {item.inputType === 'URL' ? <LinkIcon className="h-3 w-3" /> : <FileText className="h-3 w-3" />}
                    {item.inputType}
                  </span>
                </div>

                <h3 className="text-lg font-mono text-slate-900 dark:text-white truncate mb-2 max-w-2xl" title={item.input}>
                  {item.input}
                </h3>

                {item.explanation && (
                  <p className="text-gray-600 dark:text-slate-400 text-sm mb-2">
                    <span className="font-semibold text-gray-700 dark:text-slate-300">
                      {language === 'ar' ? 'التحليل:' : 'Analysis:'}
                    </span> {item.explanation}
                  </p>
                )}

                {item.recommendation && (
                  <p className="text-gray-600 dark:text-slate-400 text-sm">
                    <span className="font-semibold text-gray-700 dark:text-slate-300">
                      {language === 'ar' ? 'التوصية:' : 'Recommendation:'}
                    </span> {item.recommendation}
                  </p>
                )}
              </div>

              <div className="shrink-0">
                {item.classification === RiskLevel.Safe ? <CheckCircle className="h-8 w-8 text-green-500" /> :
                  item.classification === RiskLevel.Medium ? <AlertTriangle className="h-8 w-8 text-yellow-500" /> :
                    <AlertOctagon className="h-8 w-8 text-red-500" />}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export default History;