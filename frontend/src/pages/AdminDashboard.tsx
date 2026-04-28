import React, { useState, useEffect } from 'react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts';
import { Users, AlertTriangle, ShieldCheck, Database, RefreshCcw, Loader2, History, RotateCcw, FileText, CheckCircle, XCircle, Shield } from 'lucide-react';
import { adminAPI, AdminStatsResponse, ChartDataResponse, authHelpers } from '../services/apiService';
import { useApp } from '../context/AppContext';

const COLORS = ['#22c55e', '#ef4444', '#f97316', '#eab308'];

const AdminDashboard: React.FC = () => {
  const [stats, setStats] = useState<AdminStatsResponse | null>(null);
  const [users, setUsers] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [retraining, setRetraining] = useState(false);
  const [retrainMessage, setRetrainMessage] = useState<string | null>(null);
  const [retrainMode, setRetrainMode] = useState<'reports' | 'dataset' | 'incremental'>('reports');
  const [error, setError] = useState<string | null>(null);
  const [chartData, setChartData] = useState<ChartDataResponse | null>(null);
  const [modelVersions, setModelVersions] = useState<any[]>([]);
  const [activeVersion, setActiveVersion] = useState<string | null>(null);
  const [rollingBack, setRollingBack] = useState<string | null>(null);
  const [reports, setReports] = useState<any[]>([]);
  const [reportCounts, setReportCounts] = useState<{ pending: number; approved: number; rejected: number }>({ pending: 0, approved: 0, rejected: 0 });
  const [reportFilter, setReportFilter] = useState<string>('');
  const [reportsLoading, setReportsLoading] = useState(false);
  const [processingReport, setProcessingReport] = useState<number | null>(null);

  const { language } = useApp();

  useEffect(() => {
    loadStats();
    loadModelVersions();
    loadReports();
  }, []);

  const loadStats = async () => {
    if (!authHelpers.isAuthenticated() || !authHelpers.isAdmin()) {
      setError(language === 'ar' ? 'غير مصرح لك بالدخول' : 'Unauthorized access');
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const data = await adminAPI.getStats();
      setStats(data);
    } catch (err: any) {
      console.error('Error loading admin stats:', err);
      setError(err.message || 'Failed to load stats');
    }

    // Load users
    try {
      const usersData = await adminAPI.getUsers(1, 20);
      setUsers(usersData.users || []);
    } catch (err: any) {
      console.error('Error loading users:', err);
    }

    // Load chart data from API
    try {
      const chart = await adminAPI.getChartData('daily');
      setChartData(chart);
    } catch (err: any) {
      console.error('Error loading chart data:', err);
    }

    setLoading(false);
  };

  const handleRetrain = async () => {
    setRetraining(true);
    setRetrainMessage(null);

    try {
      await adminAPI.triggerRetrain(retrainMode, language as 'en' | 'ar');
      setRetrainMessage(
        language === 'ar'
          ? '[SUCCESS] تم إعادة تدريب النموذج بنجاح'
          : '[SUCCESS] Model retraining completed successfully'
      );
      loadModelVersions();
    } catch (err: any) {
      // Backend now returns detailed bilingual error messages
      const errorMsg = err.message || (language === 'ar' ? 'فشل التدريب' : 'Retraining failed');
      setRetrainMessage(`[ERROR] ${errorMsg}`);
    } finally {
      setRetraining(false);
    }
  };

  const loadModelVersions = async () => {
    try {
      const data = await adminAPI.getModelVersions();
      setModelVersions(data.versions || []);
      setActiveVersion(data.active_version);
    } catch (err) {
      console.error('Error loading model versions:', err);
    }
  };

  const handleRollback = async (version: string) => {
    setRollingBack(version);
    try {
      await adminAPI.rollbackModel(version);
      setRetrainMessage(
        language === 'ar'
          ? `[SUCCESS] تم التراجع للإصدار ${version}`
          : `[SUCCESS] Rolled back to ${version}`
      );
      loadModelVersions();
    } catch (err: any) {
      setRetrainMessage(
        language === 'ar'
          ? `[ERROR] فشل التراجع: ${err.message}`
          : `[ERROR] Rollback failed: ${err.message}`
      );
    } finally {
      setRollingBack(null);
    }
  };

  const loadReports = async (statusFilter = reportFilter) => {
    setReportsLoading(true);
    try {
      const data = await adminAPI.getReports(1, 50, statusFilter);
      setReports(data.reports || []);
      if (data.counts) setReportCounts(data.counts as any);
    } catch (err) {
      console.error('Error loading reports:', err);
    } finally {
      setReportsLoading(false);
    }
  };

  const handleProcessReport = async (reportId: number, action: 'approve' | 'reject', addToBlacklist = false) => {
    setProcessingReport(reportId);
    try {
      await adminAPI.processReport(reportId, action, addToBlacklist);
      loadReports();
    } catch (err: any) {
      console.error('Error processing report:', err);
    } finally {
      setProcessingReport(null);
    }
  };

  const handleReportFilterChange = (status: string) => {
    setReportFilter(status);
    loadReports(status);
  };

  // إصلاح #3: بيانات حقيقية من الباك إند
  const totalAnalyses = stats
    ? (stats.analyses.url.total + stats.analyses.text.total)
    : 0;
  const totalThreats = stats
    ? (stats.analyses.url.phishing + stats.analyses.text.phishing)
    : 0;
  const totalSafe = stats
    ? (stats.analyses.url.safe + stats.analyses.text.safe)
    : 0;

  const detectionStats = stats ? [
    { name: language === 'ar' ? 'آمن' : 'Safe', value: totalSafe },
    { name: language === 'ar' ? 'تصيد' : 'Phishing', value: totalThreats },
  ] : [];

  // إصلاح #8: البنية الصحيحة لـ chart data
  const trafficStats = (() => {
    if (!chartData) return [];
    const allDays: Record<string, number> = {};
    for (const item of (chartData.url_analyses || [])) {
      allDays[item.date] = (allDays[item.date] || 0) + item.total;
    }
    for (const item of (chartData.text_analyses || [])) {
      allDays[item.date] = (allDays[item.date] || 0) + item.total;
    }
    return Object.entries(allDays)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([date, count]) => ({
        name: new Date(date).toLocaleDateString(language === 'ar' ? 'ar-EG' : 'en-US', { weekday: 'short' }),
        value: count,
      }));
  })();

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <Loader2 className="h-10 w-10 text-blue-500 animate-spin" />
      </div>
    );
  }

  return (
    <div className="max-w-7xl mx-auto px-4 py-8">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center mb-8 gap-4">
        <h1 className="text-3xl font-bold text-slate-900 dark:text-white">
          {language === 'ar' ? 'لوحة الإدارة' : 'Admin Dashboard'}
        </h1>
        <button
          onClick={loadStats}
          className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg transition-colors"
        >
          <RefreshCcw className="h-4 w-4" />
          {language === 'ar' ? 'تحديث' : 'Refresh'}
        </button>
      </div>

      {/* Error */}
      {error && (
        <div className="mb-6 p-4 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-lg text-red-700 dark:text-red-400">
          {error}
        </div>
      )}

      {/* Stats Cards - إصلاح: قراءة البنية الصحيحة */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-10">
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow flex items-center gap-4">
          <div className="bg-blue-500/20 p-3 rounded-lg"><Users className="text-blue-500 h-8 w-8" /></div>
          <div>
            <p className="text-gray-500 dark:text-slate-400 text-sm">
              {language === 'ar' ? 'المستخدمين' : 'Total Users'}
            </p>
            <p className="text-2xl font-bold text-slate-900 dark:text-white">{stats?.users.total || 0}</p>
          </div>
        </div>
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow flex items-center gap-4">
          <div className="bg-red-500/20 p-3 rounded-lg"><AlertTriangle className="text-red-500 h-8 w-8" /></div>
          <div>
            <p className="text-gray-500 dark:text-slate-400 text-sm">
              {language === 'ar' ? 'التهديدات' : 'Threats Detected'}
            </p>
            <p className="text-2xl font-bold text-slate-900 dark:text-white">{totalThreats}</p>
          </div>
        </div>
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow flex items-center gap-4">
          <div className="bg-green-500/20 p-3 rounded-lg"><ShieldCheck className="text-green-500 h-8 w-8" /></div>
          <div>
            <p className="text-gray-500 dark:text-slate-400 text-sm">
              {language === 'ar' ? 'الفحوصات' : 'Scans Completed'}
            </p>
            <p className="text-2xl font-bold text-slate-900 dark:text-white">{totalAnalyses}</p>
          </div>
        </div>
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow flex items-center gap-4">
          <div className="bg-purple-500/20 p-3 rounded-lg"><Database className="text-purple-500 h-8 w-8" /></div>
          <div>
            <p className="text-gray-500 dark:text-slate-400 text-sm">
              {language === 'ar' ? 'نسبة الأمان' : 'Safety Rate'}
            </p>
            <p className="text-2xl font-bold text-slate-900 dark:text-white">
              {totalAnalyses > 0 ? Math.round((totalSafe / totalAnalyses) * 100) : 0}%
            </p>
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 mb-10">
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow">
          <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-4">
            {language === 'ar' ? 'ملخص التحليلات' : 'Detection Summary'}
          </h3>
          <div className="h-72">
            {detectionStats.some(d => d.value > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={detectionStats}
                    cx="50%"
                    cy="50%"
                    labelLine={false}
                    label={({ name, percent }) => `${name} ${((percent ?? 0) * 100).toFixed(0)}%`}
                    outerRadius={80}
                    fill="#8884d8"
                    dataKey="value"
                  >
                    {detectionStats.map((_entry, index) => (
                      <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155', color: '#f1f5f9' }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-gray-500 dark:text-slate-500">
                {language === 'ar' ? 'لا توجد بيانات بعد' : 'No data yet'}
              </div>
            )}
          </div>
        </div>

        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow">
          <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-4">
            {language === 'ar' ? 'نشاط الأسبوع' : 'Weekly Analysis Traffic'}
          </h3>
          <div className="h-72">
            {trafficStats.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={trafficStats}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                  <XAxis dataKey="name" stroke="#94a3b8" />
                  <YAxis stroke="#94a3b8" />
                  <Tooltip cursor={{ fill: '#334155' }} contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155', color: '#f1f5f9' }} />
                  <Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-gray-500 dark:text-slate-500">
                {language === 'ar' ? 'لا توجد بيانات بعد' : 'No data yet'}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* AI Model Management — Enhanced with mode selector and version history */}
      <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow mb-10">
        <div className="flex flex-col md:flex-row justify-between items-start md:items-center mb-6 gap-4">
          <div>
            <h3 className="text-lg font-semibold text-slate-900 dark:text-white">
              {language === 'ar' ? 'إدارة نماذج الذكاء الاصطناعي' : 'AI Model Management'}
            </h3>
            <p className="text-gray-500 dark:text-slate-400 text-sm">
              {language === 'ar' ? 'اختر وضع التدريب وأعد تدريب النموذج أو تراجع لإصدار سابق' : 'Select training mode, retrain model, or rollback to a previous version'}
            </p>
          </div>
          <div className="flex items-center gap-3">
            <select
              value={retrainMode}
              onChange={(e) => setRetrainMode(e.target.value as any)}
              disabled={retraining}
              className="bg-white dark:bg-slate-900 border border-gray-300 dark:border-slate-600 text-slate-900 dark:text-white rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500"
            >
              <option value="reports">{language === 'ar' ? 'تقارير + بيانات أصلية' : 'Reports + Original Data'}</option>
              <option value="dataset">{language === 'ar' ? 'البيانات الكاملة' : 'Full Dataset'}</option>
              <option value="incremental">{language === 'ar' ? 'تدريب تزايدي (سريع)' : 'Incremental (Fast)'}</option>
            </select>
            <button
              onClick={handleRetrain}
              disabled={retraining}
              className="flex items-center gap-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white px-4 py-2 rounded-lg text-sm font-medium transition-colors whitespace-nowrap"
            >
              {retraining ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCcw className="h-4 w-4" />}
              {retraining
                ? (language === 'ar' ? 'جاري التدريب...' : 'Retraining...')
                : (language === 'ar' ? 'إعادة التدريب' : 'Trigger Retraining')
              }
            </button>
          </div>
        </div>

        {/* Retrain message */}
        {retrainMessage && (
          <div className={`mb-4 p-3 rounded-lg text-sm ${retrainMessage.includes('[SUCCESS]')
            ? 'bg-green-50 dark:bg-green-500/10 text-green-700 dark:text-green-400 border border-green-200 dark:border-green-500/20'
            : 'bg-red-50 dark:bg-red-500/10 text-red-700 dark:text-red-400 border border-red-200 dark:border-red-500/20'
            }`}>
            {retrainMessage}
          </div>
        )}

        {/* Active Models Table */}
        <div className="overflow-x-auto mb-6">
          <table className="w-full text-left text-sm text-gray-600 dark:text-slate-400">
            <thead className="bg-gray-50 dark:bg-slate-900 text-xs uppercase text-gray-500 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">{language === 'ar' ? 'النموذج' : 'Model'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'النوع' : 'Type'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'الوظيفة' : 'Function'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'عدد التحليلات' : 'Analyses'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'الحالة' : 'Status'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-slate-700">
              <tr>
                <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">XGBoost Classifier</td>
                <td className="px-4 py-3">{language === 'ar' ? 'تحليل الروابط' : 'URL Analysis'}</td>
                <td className="px-4 py-3">{language === 'ar' ? '87 خاصية مستخرجة' : '87 extracted features'}</td>
                <td className="px-4 py-3 font-medium">{stats?.analyses.url.total || 0}</td>
                <td className="px-4 py-3"><span className="bg-green-100 dark:bg-green-500/20 text-green-600 dark:text-green-400 px-2 py-1 rounded-full text-xs">{language === 'ar' ? 'نشط' : 'Active'}</span></td>
              </tr>
              <tr>
                <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">BERT (bert-finetuned-phishing)</td>
                <td className="px-4 py-3">{language === 'ar' ? 'تحليل النصوص' : 'Text Analysis'}</td>
                <td className="px-4 py-3">{language === 'ar' ? 'إنجليزي + عربي (AraBERT)' : 'English + Arabic (AraBERT)'}</td>
                <td className="px-4 py-3 font-medium">{stats?.analyses.text.total || 0}</td>
                <td className="px-4 py-3"><span className="bg-green-100 dark:bg-green-500/20 text-green-600 dark:text-green-400 px-2 py-1 rounded-full text-xs">{language === 'ar' ? 'نشط' : 'Active'}</span></td>
              </tr>
              <tr>
                <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">K-Means Clustering</td>
                <td className="px-4 py-3">{language === 'ar' ? 'مراقبة الشبكة' : 'Network Monitor'}</td>
                <td className="px-4 py-3">{language === 'ar' ? 'كشف الأنشطة غير الطبيعية' : 'Anomaly detection'}</td>
                <td className="px-4 py-3 font-medium">{stats?.analyses.network.total_alerts || 0}</td>
                <td className="px-4 py-3"><span className="bg-blue-100 dark:bg-blue-500/20 text-blue-600 dark:text-blue-400 px-2 py-1 rounded-full text-xs">{language === 'ar' ? 'نشط' : 'Active'}</span></td>
              </tr>
              <tr>
                <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">Multi-Source Verifier</td>
                <td className="px-4 py-3">{language === 'ar' ? 'تحقق خارجي' : 'External Verification'}</td>
                <td className="px-4 py-3">PhishTank + Google Safe Browsing</td>
                <td className="px-4 py-3 font-medium">-</td>
                <td className="px-4 py-3"><span className="bg-green-100 dark:bg-green-500/20 text-green-600 dark:text-green-400 px-2 py-1 rounded-full text-xs">{language === 'ar' ? 'نشط' : 'Active'}</span></td>
              </tr>
            </tbody>
          </table>
        </div>

        {/* Model Version History */}
        {modelVersions.length > 0 && (
          <div className="mt-4">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-white mb-3 flex items-center gap-2">
              <History className="h-4 w-4 text-purple-500" />
              {language === 'ar' ? 'تاريخ إصدارات النموذج' : 'Model Version History'}
            </h4>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm text-gray-600 dark:text-slate-400">
                <thead className="bg-gray-50 dark:bg-slate-900 text-xs uppercase text-gray-500 dark:text-slate-300">
                  <tr>
                    <th className="px-3 py-2">{language === 'ar' ? 'الإصدار' : 'Version'}</th>
                    <th className="px-3 py-2">{language === 'ar' ? 'المصدر' : 'Source'}</th>
                    <th className="px-3 py-2">{language === 'ar' ? 'الدقة' : 'Accuracy'}</th>
                    <th className="px-3 py-2">F1</th>
                    <th className="px-3 py-2">{language === 'ar' ? 'التاريخ' : 'Date'}</th>
                    <th className="px-3 py-2">{language === 'ar' ? 'إجراء' : 'Action'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-200 dark:divide-slate-700">
                  {modelVersions.slice(0, 10).map((v: any) => (
                    <tr key={v.version} className={`${v.is_active ? 'bg-blue-50/50 dark:bg-blue-500/5' : ''}`}>
                      <td className="px-3 py-2 font-mono text-xs">
                        {v.version}
                        {v.is_active && (
                          <span className="ml-2 bg-blue-100 dark:bg-blue-500/20 text-blue-600 dark:text-blue-400 px-1.5 py-0.5 rounded text-xs">
                            {language === 'ar' ? 'نشط' : 'Active'}
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${v.source === 'reports' ? 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400' :
                          v.source === 'incremental' ? 'bg-purple-100 dark:bg-purple-500/20 text-purple-700 dark:text-purple-400' :
                            v.source === 'rollback' ? 'bg-gray-100 dark:bg-gray-500/20 text-gray-700 dark:text-gray-400' :
                              'bg-blue-100 dark:bg-blue-500/20 text-blue-700 dark:text-blue-400'
                          }`}>
                          {v.source}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-semibold">{v.accuracy?.toFixed(1)}%</td>
                      <td className="px-3 py-2">{v.f1_score?.toFixed(1)}%</td>
                      <td className="px-3 py-2 text-xs">
                        {v.timestamp ? new Date(v.timestamp).toLocaleDateString(language === 'ar' ? 'ar-EG' : 'en-US') : '-'}
                      </td>
                      <td className="px-3 py-2">
                        {!v.is_active && (
                          <button
                            onClick={() => handleRollback(v.version)}
                            disabled={rollingBack === v.version}
                            className="flex items-center gap-1 text-xs text-amber-600 dark:text-amber-400 hover:text-amber-700 dark:hover:text-amber-300 transition-colors disabled:opacity-50"
                          >
                            {rollingBack === v.version ? <Loader2 className="h-3 w-3 animate-spin" /> : <RotateCcw className="h-3 w-3" />}
                            {language === 'ar' ? 'تراجع' : 'Rollback'}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* User Reports Management */}
      <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow mb-10">
        <div className="flex flex-col md:flex-row justify-between items-start md:items-center mb-4 gap-3">
          <h3 className="text-lg font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <FileText className="h-5 w-5 text-amber-500" />
            {language === 'ar' ? 'تقارير المستخدمين' : 'User Reports'}
            {reportCounts.pending > 0 && (
              <span className="bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400 px-2 py-0.5 rounded-full text-xs font-medium">
                {reportCounts.pending} {language === 'ar' ? 'معلق' : 'pending'}
              </span>
            )}
          </h3>
          <div className="flex items-center gap-2">
            {['', 'pending', 'approved', 'rejected'].map(status => (
              <button
                key={status}
                onClick={() => handleReportFilterChange(status)}
                className={`px-3 py-1.5 text-xs rounded-lg font-medium transition-colors ${reportFilter === status
                    ? 'bg-blue-600 text-white'
                    : 'bg-gray-100 dark:bg-slate-700 text-gray-600 dark:text-slate-400 hover:bg-gray-200 dark:hover:bg-slate-600'
                  }`}
              >
                {status === '' ? (language === 'ar' ? 'الكل' : 'All') :
                  status === 'pending' ? (language === 'ar' ? 'معلق' : 'Pending') :
                    status === 'approved' ? (language === 'ar' ? 'مقبول' : 'Approved') :
                      (language === 'ar' ? 'مرفوض' : 'Rejected')}
              </button>
            ))}
          </div>
        </div>

        {reportsLoading ? (
          <div className="flex items-center justify-center py-8">
            <Loader2 className="h-6 w-6 text-blue-500 animate-spin" />
          </div>
        ) : reports.length === 0 ? (
          <div className="text-center py-8 text-gray-500 dark:text-slate-500">
            {language === 'ar' ? 'لا توجد تقارير' : 'No reports found'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm text-gray-600 dark:text-slate-400">
              <thead className="bg-gray-50 dark:bg-slate-900 text-xs uppercase text-gray-500 dark:text-slate-300">
                <tr>
                  <th className="px-3 py-2">#</th>
                  <th className="px-3 py-2">{language === 'ar' ? 'المحتوى' : 'Content'}</th>
                  <th className="px-3 py-2">{language === 'ar' ? 'النوع' : 'Type'}</th>
                  <th className="px-3 py-2">{language === 'ar' ? 'تصنيف المستخدم' : 'User Label'}</th>
                  <th className="px-3 py-2">{language === 'ar' ? 'تنبؤ النموذج' : 'Model Prediction'}</th>
                  <th className="px-3 py-2">{language === 'ar' ? 'الحالة' : 'Status'}</th>
                  <th className="px-3 py-2">{language === 'ar' ? 'التاريخ' : 'Date'}</th>
                  <th className="px-3 py-2">{language === 'ar' ? 'إجراءات' : 'Actions'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200 dark:divide-slate-700">
                {reports.map((report: any) => (
                  <tr key={report.report_id} className="hover:bg-gray-50 dark:hover:bg-slate-700/50 transition-colors">
                    <td className="px-3 py-2 text-xs text-gray-400">{report.report_id}</td>
                    <td className="px-3 py-2 max-w-[200px] truncate font-mono text-xs" title={report.content}>
                      {report.content?.length > 50 ? report.content.substring(0, 50) + '...' : report.content}
                    </td>
                    <td className="px-3 py-2">
                      <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${report.content_type === 'url'
                          ? 'bg-blue-100 dark:bg-blue-500/20 text-blue-700 dark:text-blue-400'
                          : 'bg-purple-100 dark:bg-purple-500/20 text-purple-700 dark:text-purple-400'
                        }`}>
                        {report.content_type === 'url' ? 'URL' : (language === 'ar' ? 'نص' : 'Text')}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${report.reported_label === 'phishing'
                          ? 'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400'
                          : 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400'
                        }`}>
                        {report.reported_label === 'phishing'
                          ? (language === 'ar' ? 'تصيد' : 'Phishing')
                          : (language === 'ar' ? 'آمن' : 'Safe')}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-xs">{report.original_prediction || '-'}</td>
                    <td className="px-3 py-2">
                      <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${report.status === 'pending' ? 'bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400' :
                          report.status === 'approved' ? 'bg-green-100 dark:bg-green-500/20 text-green-700 dark:text-green-400' :
                            'bg-red-100 dark:bg-red-500/20 text-red-700 dark:text-red-400'
                        }`}>
                        {report.status === 'pending' ? (language === 'ar' ? 'معلق' : 'Pending') :
                          report.status === 'approved' ? (language === 'ar' ? 'مقبول' : 'Approved') :
                            (language === 'ar' ? 'مرفوض' : 'Rejected')}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-xs">
                      {report.created_at ? new Date(report.created_at).toLocaleDateString(language === 'ar' ? 'ar-EG' : 'en-US') : '-'}
                    </td>
                    <td className="px-3 py-2">
                      {report.status === 'pending' && (
                        <div className="flex items-center gap-1">
                          <button
                            onClick={() => handleProcessReport(report.report_id, 'approve', report.reported_label === 'phishing')}
                            disabled={processingReport === report.report_id}
                            className="flex items-center gap-1 text-xs text-green-600 dark:text-green-400 hover:text-green-700 disabled:opacity-50 px-2 py-1 rounded hover:bg-green-50 dark:hover:bg-green-500/10 transition-colors"
                            title={language === 'ar' ? 'موافقة (+ إضافة للقائمة السوداء إن كان تصيد)' : 'Approve (+ add to blacklist if phishing)'}
                          >
                            {processingReport === report.report_id ? <Loader2 className="h-3 w-3 animate-spin" /> : <CheckCircle className="h-3.5 w-3.5" />}
                            {language === 'ar' ? 'موافقة' : 'Approve'}
                          </button>
                          <button
                            onClick={() => handleProcessReport(report.report_id, 'reject')}
                            disabled={processingReport === report.report_id}
                            className="flex items-center gap-1 text-xs text-red-600 dark:text-red-400 hover:text-red-700 disabled:opacity-50 px-2 py-1 rounded hover:bg-red-50 dark:hover:bg-red-500/10 transition-colors"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            {language === 'ar' ? 'رفض' : 'Reject'}
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* User Management */}
      <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow">
        <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-4 flex items-center gap-2">
          <Users className="h-5 w-5 text-blue-500" />
          {language === 'ar' ? 'إدارة المستخدمين' : 'User Management'}
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm text-gray-600 dark:text-slate-400">
            <thead className="bg-gray-50 dark:bg-slate-900 text-xs uppercase text-gray-500 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">{language === 'ar' ? 'اسم المستخدم' : 'Username'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'البريد الإلكتروني' : 'Email'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'الدور' : 'Role'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'الحالة' : 'Status'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'تاريخ الإنشاء' : 'Created'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-slate-700">
              {users.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-gray-500 dark:text-slate-500">
                    {language === 'ar' ? 'لا يوجد مستخدمين' : 'No users found'}
                  </td>
                </tr>
              ) : (
                users.map((user, index) => (
                  <tr key={index} className="hover:bg-gray-50 dark:hover:bg-slate-700/50 transition-colors">
                    <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">{user.username}</td>
                    <td className="px-4 py-3">{user.email}</td>
                    <td className="px-4 py-3">
                      <span className={`px-2 py-1 rounded-full text-xs font-medium ${user.role === 'admin'
                        ? 'bg-purple-100 dark:bg-purple-500/20 text-purple-600 dark:text-purple-400'
                        : 'bg-gray-100 dark:bg-slate-700 text-gray-600 dark:text-slate-400'
                        }`}>
                        {user.role}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`px-2 py-1 rounded-full text-xs ${user.is_active !== false
                        ? 'bg-green-100 dark:bg-green-500/20 text-green-600 dark:text-green-400'
                        : 'bg-red-100 dark:bg-red-500/20 text-red-600 dark:text-red-400'
                        }`}>
                        {user.is_active !== false
                          ? (language === 'ar' ? 'نشط' : 'Active')
                          : (language === 'ar' ? 'معطل' : 'Inactive')
                        }
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      {user.created_at
                        ? new Date(user.created_at).toLocaleDateString(language === 'ar' ? 'ar-EG' : 'en-US')
                        : '-'
                      }
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default AdminDashboard;