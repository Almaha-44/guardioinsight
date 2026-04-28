import React, { useState, useEffect } from 'react';
// إصلاح #10: إزالة Packet import غير المستخدم
import { Activity, ShieldAlert, Wifi, Play, Pause, Server, RefreshCw, Loader2 } from 'lucide-react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { networkAPI, NetworkStats, NetworkAlert, authHelpers } from '../services/apiService';
import { useApp } from '../context/AppContext';

const NetworkMonitor: React.FC = () => {
  const [monitoring, setMonitoring] = useState(false);
  const [liveStats, setLiveStats] = useState<NetworkStats | null>(null);
  const [chartData, setChartData] = useState<{ time: string; upload: number; download: number }[]>([]);
  const [alerts, setAlerts] = useState<NetworkAlert[]>([]);
  const [interfaces, setInterfaces] = useState<any[]>([]);
  const [connections, setConnections] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { language, t } = useApp();

  // Initial load
  useEffect(() => {
    loadInitialData();
  }, []);

  // Auto-update when monitoring
  useEffect(() => {
    let interval: ReturnType<typeof setInterval>;

    if (monitoring) {
      interval = setInterval(() => {
        loadLiveStats();
        loadConnections();
      }, 2000);
    }

    return () => clearInterval(interval);
  }, [monitoring]);

  // إصلاح #9: ربط Start/Stop بالباك إند الحقيقي
  const toggleMonitoring = async () => {
    try {
      if (monitoring) {
        await networkAPI.stopMonitoring();
      } else {
        await networkAPI.startMonitoring();
      }
      setMonitoring(!monitoring);
    } catch (err: any) {
      // لو الباك إند ما عنده start/stop، اشتغل محلياً
      console.warn('Network start/stop not available, using local toggle');
      setMonitoring(!monitoring);
    }
  };

  const loadInitialData = async () => {
    setLoading(true);
    setError(null);

    // Check authentication first — all network endpoints require JWT
    if (!authHelpers.isAuthenticated()) {
      setError(language === 'ar'
        ? 'يرجى تسجيل الدخول لعرض بيانات الشبكة'
        : 'Please login to view network data');
      setLoading(false);
      return;
    }

    try {
      const [liveRes, interfacesRes] = await Promise.all([
        networkAPI.getLiveStats(),
        networkAPI.getInterfaces(),
      ]);

      setLiveStats(liveRes.live_stats);
      setInterfaces(interfacesRes.interfaces || []);

      // Load connections
      try {
        const connRes = await networkAPI.getConnections(30, false);
        setConnections(connRes.connections || []);
      } catch (e) {
        console.log('Could not load connections');
      }

      // Try to load alerts if authenticated
      if (authHelpers.isAuthenticated()) {
        try {
          const alertsRes = await networkAPI.getAlerts(10, true, language);
          const allAlerts = [
            ...(alertsRes.database_alerts || []),
            ...(alertsRes.session_alerts || [])
          ];
          setAlerts(allAlerts);
        } catch (e) {
          console.log('Could not load alerts');
        }
      }
    } catch (err: any) {
      setError(err.message || 'Failed to load network data');
    } finally {
      setLoading(false);
    }
  };

  const loadLiveStats = async () => {
    try {
      const res = await networkAPI.getLiveStats();
      setLiveStats(res.live_stats);

      const now = new Date().toLocaleTimeString();
      setChartData(prev => {
        const newData = [...prev, {
          time: now,
          upload: res.live_stats.upload_speed / 1024,
          download: res.live_stats.download_speed / 1024,
        }];
        return newData.slice(-20);
      });
    } catch (err) {
      console.error('Error loading live stats:', err);
    }
  };

  const loadConnections = async () => {
    try {
      const res = await networkAPI.getConnections(30, false);
      setConnections(res.connections || []);
    } catch (err) {
      console.error('Error loading connections:', err);
    }
  };

  const runSecurityScan = async () => {
    if (!authHelpers.isAuthenticated()) {
      setError(language === 'ar' ? 'يرجى تسجيل الدخول لإجراء فحص أمني' : 'Please login to run security scan');
      return;
    }

    setScanning(true);
    setError(null);

    try {
      await networkAPI.runSecurityScan(language);
      await loadInitialData();
    } catch (err: any) {
      setError(err.message || 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  };

  const formatSpeed = (bytesPerSec: number) => {
    if (!bytesPerSec || bytesPerSec === 0) return '0 B/s';
    return formatBytes(bytesPerSec) + '/s';
  };



  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center">
          <Loader2 className="h-10 w-10 text-blue-500 animate-spin mx-auto mb-4" />
          <p className="text-gray-600 dark:text-slate-400">
            {language === 'ar' ? 'جاري تحميل البيانات...' : 'Loading network data...'}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-7xl mx-auto px-4 py-8">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center mb-8 gap-4">
        <div>
          <h1 className="text-3xl font-bold text-slate-900 dark:text-white flex items-center gap-3">
            <Activity className="text-green-500" />
            {language === 'ar' ? 'مراقبة الشبكة' : 'Network Monitor'}
          </h1>
          <p className="text-gray-600 dark:text-slate-400 mt-1">
            {language === 'ar' ? 'تحليل حركة المرور واكتشاف الأنشطة المشبوهة' : 'Real-time traffic analysis and anomaly detection'}
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={toggleMonitoring}
            className={`flex items-center gap-2 px-6 py-3 rounded-lg font-bold transition-all ${monitoring
              ? 'bg-red-600 hover:bg-red-700 text-white'
              : 'bg-green-600 hover:bg-green-700 text-white'
              }`}
          >
            {monitoring ? <Pause className="h-5 w-5" /> : <Play className="h-5 w-5" />}
            {monitoring
              ? (language === 'ar' ? 'إيقاف' : 'Stop')
              : (language === 'ar' ? 'بدء المراقبة' : 'Start Monitoring')
            }
          </button>
          <button
            onClick={runSecurityScan}
            disabled={scanning}
            className="flex items-center gap-2 px-4 py-3 rounded-lg font-medium bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white transition-all"
          >
            {scanning ? <Loader2 className="h-5 w-5 animate-spin" /> : <ShieldAlert className="h-5 w-5" />}
            {language === 'ar' ? 'فحص أمني' : 'Security Scan'}
          </button>
        </div>
      </div>

      {/* Error */}
      {error && (
        <div className="mb-6 p-4 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-lg text-red-700 dark:text-red-400">
          {error}
        </div>
      )}

      {/* Stats Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700">
          <div className="text-sm text-gray-500 dark:text-slate-400 mb-1">
            {language === 'ar' ? 'سرعة الرفع' : 'Upload Speed'}
          </div>
          <div className="text-2xl font-bold text-slate-900 dark:text-white">
            {liveStats ? formatSpeed(liveStats.upload_speed) : '-'}
          </div>
        </div>
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700">
          <div className="text-sm text-gray-500 dark:text-slate-400 mb-1">
            {language === 'ar' ? 'سرعة التحميل' : 'Download Speed'}
          </div>
          <div className="text-2xl font-bold text-slate-900 dark:text-white">
            {liveStats ? formatSpeed(liveStats.download_speed) : '-'}
          </div>
        </div>
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700">
          <div className="text-sm text-gray-500 dark:text-slate-400 mb-1">
            {language === 'ar' ? 'اتصالات نشطة' : 'Active Connections'}
          </div>
          <div className="text-2xl font-bold text-slate-900 dark:text-white">
            {liveStats?.active_connections || 0}
          </div>
        </div>
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700">
          <div className="text-sm text-gray-500 dark:text-slate-400 mb-1">
            {language === 'ar' ? 'التنبيهات' : 'Alerts'}
          </div>
          <div className={`text-2xl font-bold ${alerts.length > 0 ? 'text-red-500' : 'text-green-500'}`}>
            {alerts.length}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        {/* Chart Section */}
        <div className="lg:col-span-2 bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow-lg">
          <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-4 flex items-center gap-2">
            <Wifi className="h-5 w-5 text-blue-500" />
            {language === 'ar' ? 'حركة المرور' : 'Traffic Volume'}
          </h3>
          <div className="h-64 w-full">
            {chartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155', color: '#f1f5f9' }}
                  />
                  <Line type="monotone" dataKey="upload" stroke="#3b82f6" strokeWidth={2} dot={false} name="Upload (KB/s)" />
                  <Line type="monotone" dataKey="download" stroke="#10b981" strokeWidth={2} dot={false} name="Download (KB/s)" />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-gray-500 dark:text-slate-500">
                {language === 'ar' ? 'ابدأ المراقبة لرؤية البيانات' : 'Start monitoring to see data'}
              </div>
            )}
          </div>
        </div>

        {/* Alerts Section */}
        <div className="bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow-lg">
          <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-4 flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-red-500" />
            {language === 'ar' ? 'التنبيهات الأخيرة' : 'Recent Alerts'}
          </h3>
          <div className="space-y-3 h-64 overflow-y-auto">
            {alerts.length === 0 ? (
              <div className="text-gray-500 dark:text-slate-500 text-center py-10">
                {language === 'ar' ? 'لا توجد تنبيهات' : 'No anomalies detected'}
              </div>
            ) : (
              alerts.map((alert: any, index) => {
                const typeMap: Record<string, string> = {
                  'Port Scan Detected': 'كشف فحص منافذ',
                  'Traffic Anomaly': 'نمط مرور غير طبيعي',
                  'Suspicious Connection': 'اتصال مشبوه',
                  'High Traffic': 'حركة مرور عالية',
                  'Suspicious Port': 'منفذ مشبوه',
                };
                const displayType = language === 'ar' ? (typeMap[alert.alert_type] || alert.alert_type) : alert.alert_type;
                const displayDesc = (alert as any).explanation || alert.description;
                const recs: string[] = (alert as any).recommendations || [];
                return (
                  <div key={index} className={`p-3 rounded border-l-4 ${alert.severity === 'High'
                    ? 'bg-red-50 dark:bg-red-500/10 border-red-500'
                    : alert.severity === 'Medium'
                      ? 'bg-yellow-50 dark:bg-yellow-500/10 border-yellow-500'
                      : 'bg-blue-50 dark:bg-blue-500/10 border-blue-500'
                    }`}>
                    <div className="flex items-center justify-between">
                      <div className="font-medium text-sm text-slate-900 dark:text-white">{displayType}</div>
                      <span className={`text-xs px-2 py-0.5 rounded-full font-bold ${alert.severity === 'High' ? 'bg-red-500/20 text-red-500'
                          : alert.severity === 'Medium' ? 'bg-yellow-500/20 text-yellow-600 dark:text-yellow-400'
                            : 'bg-blue-500/20 text-blue-500'
                        }`}>{alert.severity}</span>
                    </div>
                    <div className="text-xs text-gray-600 dark:text-slate-400 mt-1">{displayDesc}</div>
                    {recs.length > 0 && (
                      <div className="mt-2 space-y-1">
                        {recs.slice(0, 2).map((rec, i) => (
                          <div key={i} className="text-xs text-gray-500 dark:text-slate-500">{rec}</div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* Packet Log — بيانات حقيقية من الباك إند */}
      <div className="mt-8 bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700 shadow-lg">
        <div className="flex justify-between items-center mb-4">
          <h3 className="text-lg font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <Server className="h-5 w-5 text-purple-500" />
            {language === 'ar' ? 'سجل الحزم' : 'Packet Log'}
          </h3>
          <button
            onClick={loadConnections}
            className="flex items-center gap-1 px-3 py-1.5 text-sm bg-gray-100 dark:bg-slate-700 text-gray-700 dark:text-slate-300 rounded-lg hover:bg-gray-200 dark:hover:bg-slate-600 transition-colors"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {language === 'ar' ? 'تحديث' : 'Refresh'}
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-gray-50 dark:bg-slate-900 text-xs uppercase text-gray-500 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3 rounded-tl-lg">{language === 'ar' ? 'الوقت' : 'Time'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'عنوان المصدر' : 'Source IP'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'عنوان الوجهة' : 'Dest IP'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'البروتوكول' : 'Protocol'}</th>
                <th className="px-4 py-3">{language === 'ar' ? 'الحجم' : 'Size (B)'}</th>
                <th className="px-4 py-3 rounded-tr-lg">{language === 'ar' ? 'الحالة' : 'Status'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-slate-700 text-gray-600 dark:text-slate-400">
              {connections.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-gray-500 dark:text-slate-500 text-sm">
                    {language === 'ar' ? 'ابدأ المراقبة لعرض بيانات الحزم' : 'Start monitoring to see packet data.'}
                  </td>
                </tr>
              ) : (
                connections.slice(0, 30).map((conn, index) => (
                  <tr key={index} className="hover:bg-gray-50 dark:hover:bg-slate-700/50 transition-colors">
                    <td className="px-4 py-2.5 font-mono text-xs">
                      {conn.timestamp ? new Date(conn.timestamp).toLocaleTimeString() : '-'}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs">
                      {conn.source_ip || conn.local_address || '-'}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs">
                      {conn.dest_ip || conn.remote_address || <span className="text-gray-400 dark:text-slate-600 italic">N/A</span>}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className="px-2 py-0.5 bg-gray-100 dark:bg-slate-700 rounded text-xs font-medium">
                        {conn.type || 'TCP'}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs">
                      {conn.size != null ? formatBytes(conn.size) : '-'}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={`px-2 py-1 rounded-full text-xs font-bold ${conn.security_status === 'Suspicious'
                        ? 'bg-red-500/20 text-red-400'
                        : 'bg-green-500/20 text-green-400'
                        }`}>
                        {conn.security_status || conn.status || 'Normal'}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          {connections.length > 30 && (
            <div className="text-center text-sm text-gray-500 dark:text-slate-500 py-2 border-t border-gray-200 dark:border-slate-700">
              {language === 'ar'
                ? `عرض 30 من ${connections.length} اتصال`
                : `Showing 30 of ${connections.length} connections`
              }
            </div>
          )}
        </div>
      </div>

      {/* Network Interfaces */}
      {interfaces.length > 0 && (
        <div className="mt-8 bg-white dark:bg-slate-800 p-6 rounded-xl border border-gray-200 dark:border-slate-700">
          <h3 className="text-lg font-semibold text-slate-900 dark:text-white mb-4 flex items-center gap-2">
            <Server className="h-5 w-5 text-purple-500" />
            {language === 'ar' ? 'واجهات الشبكة' : 'Network Interfaces'}
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {interfaces.slice(0, 4).map((iface, index) => (
              <div key={index} className="p-4 bg-gray-50 dark:bg-slate-900 rounded-lg border border-gray-200 dark:border-slate-700">
                <div className="font-medium text-slate-900 dark:text-white text-sm truncate">{iface.name}</div>
                <div className="flex items-center gap-2 mt-2">
                  <span className={`w-2 h-2 rounded-full ${iface.is_up ? 'bg-green-500' : 'bg-gray-400'}`}></span>
                  <span className="text-xs text-gray-600 dark:text-slate-400">
                    {iface.is_up ? (language === 'ar' ? 'نشط' : 'Active') : (language === 'ar' ? 'غير نشط' : 'Inactive')}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default NetworkMonitor;