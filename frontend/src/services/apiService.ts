/**
 * Guardio Insight - Production API Service
 * Connects to Flask Backend at http://127.0.0.1:5001
 */
import { AnalysisResult, RiskLevel, VerificationSource } from '../types';

const API_BASE_URL = 'http://127.0.0.1:5001';

// Helper to get auth token
const getAuthToken = (): string | null => localStorage.getItem('access_token');

// Helper to make API requests
async function apiRequest<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getAuthToken();

  const headers: HeadersInit = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...options.headers,
  };

  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    ...options,
    headers,
  });

  // Handle expired/invalid session: only when user WAS logged in (has a token)
  // Without token (e.g. login attempt), let the error fall through to show real message
  if ((response.status === 401 || response.status === 422) && token) {
    localStorage.removeItem('access_token');
    localStorage.removeItem('user');
    window.location.href = '/#/auth';
    throw new Error('Unauthorized');
  }

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.error || `API Error: ${response.status}`);
  }

  return response.json();
}

// ============================================
// Authentication APIs
// ============================================
export interface LoginResponse {
  access_token: string;
  user: {
    id: number;
    username: string;
    email: string;
    role: string;
  };
}

export const authAPI = {
  login: (email: string, password: string, language: string = 'en'): Promise<LoginResponse> =>
    apiRequest('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password, language }),
    }),

  register: (username: string, email: string, password: string, language: string = 'en'): Promise<LoginResponse> =>
    apiRequest('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, email, password, language }),
    }),

  logout: (): Promise<void> =>
    apiRequest('/api/auth/logout', { method: 'POST' }),

  getCurrentUser: (): Promise<{ user: LoginResponse['user'] }> =>
    apiRequest('/api/auth/me'),

  changePassword: (oldPassword: string, newPassword: string) =>
    apiRequest('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
    }),
};

// ============================================
// URL Analysis APIs
// ============================================
interface URLAnalysisResponse {
  prediction: 'Safe' | 'Phishing' | 'Suspicious';
  confidence: number;
  severity: 'Low' | 'Medium' | 'High';
  explanation: string;
  recommendations: string[];
  features?: Record<string, any>;
  sources_checked?: number;
  sources_flagged?: number;

  verification_details?: {
    ml_model?: { is_phishing: boolean; confidence: number };
    phishtank?: { in_database: boolean; verified?: boolean; confidence?: number };
    google_safe_browsing?: { is_threat: boolean; threat_types?: string[] };
  };
}

export const urlAPI = {
  analyze: async (url: string, language: 'en' | 'ar' = 'en'): Promise<AnalysisResult> => {
    const data = await apiRequest<URLAnalysisResponse>('/api/url/analyze', {
      method: 'POST',
      body: JSON.stringify({ url, language }),
    });

    // Map backend response to AnalysisResult format
    let classification: RiskLevel;
    if (data.prediction === 'Phishing') {
      classification = RiskLevel.Dangerous;
    } else if (data.prediction === 'Suspicious' || data.confidence < 70) {
      classification = RiskLevel.Medium;
    } else {
      classification = RiskLevel.Safe;
    }


    const verificationSources: VerificationSource[] = [];
    if (data.verification_details) {
      if (data.verification_details.ml_model) {
        verificationSources.push({
          name: 'XGBoost ML Model',
          is_phishing: data.verification_details.ml_model.is_phishing,
          confidence: data.verification_details.ml_model.confidence,
        });
      }
      if (data.verification_details.phishtank) {
        verificationSources.push({
          name: 'PhishTank',
          is_phishing: data.verification_details.phishtank.in_database,
          verified: data.verification_details.phishtank.verified,
          confidence: data.verification_details.phishtank.confidence,
        });
      }
      if (data.verification_details.google_safe_browsing) {
        verificationSources.push({
          name: 'Google Safe Browsing',
          is_phishing: data.verification_details.google_safe_browsing.is_threat,
          threats: data.verification_details.google_safe_browsing.threat_types,
        });
      }
    }

    const recommendationsList = data.recommendations || [];

    return {
      classification,
      severity: data.severity,
      confidence: data.confidence,
      explanation: data.explanation,
      recommendation: recommendationsList.join('\n') ||
        (language === 'ar' ? 'توخى الحذر عند التعامل مع هذا الرابط.' : 'Exercise caution with this URL.'),
      recommendations: recommendationsList,
      timestamp: new Date().toISOString(),
      input: url,
      inputType: 'URL',
      features: data.features,
      sources_checked: data.sources_checked,
      sources_flagged: data.sources_flagged,
      verificationSources,
    };
  },

  getHistory: (limit = 50, offset = 0) =>
    apiRequest<{ analyses: any[]; total: number }>(`/api/url/history?limit=${limit}&offset=${offset}`),

  getHistoryDetail: (id: number) =>
    apiRequest<any>(`/api/url/history/${id}`),

  report: (url: string, label: string, originalPrediction: string) =>
    apiRequest<{ message: string }>('/api/url/report', {
      method: 'POST',
      body: JSON.stringify({ url, label, original_prediction: originalPrediction }),
    }),

  getStats: () =>
    apiRequest<{ total_analyses: number; safe_count: number; phishing_count: number }>('/api/url/stats'),
};

// ============================================
// Text Analysis APIs
// ============================================
interface TextAnalysisResponse {
  prediction: 'Safe' | 'Phishing' | 'Suspicious';
  confidence: number;
  severity: 'Low' | 'Medium' | 'High';
  explanation: string;
  recommendations: string[];
  language: 'en' | 'ar';
  features?: Record<string, any>;
}

export const textAPI = {
  analyze: async (text: string, language: 'en' | 'ar' = 'en'): Promise<AnalysisResult> => {
    const data = await apiRequest<TextAnalysisResponse>('/api/text/analyze', {
      method: 'POST',
      body: JSON.stringify({ text, text_type: 'general', language }),
    });

    let classification: RiskLevel;
    if (data.prediction === 'Phishing') {
      classification = RiskLevel.Dangerous;
    } else if (data.prediction === 'Suspicious' || data.confidence < 70) {
      classification = RiskLevel.Medium;
    } else {
      classification = RiskLevel.Safe;
    }

    const recommendationsList = data.recommendations || [];

    return {
      classification,
      severity: data.severity,
      confidence: data.confidence,
      explanation: data.explanation,
      recommendation: recommendationsList.join('\n') ||
        (language === 'ar' ? 'توخى الحذر من هذه الرسالة.' : 'Be cautious with this message.'),
      recommendations: recommendationsList,
      timestamp: new Date().toISOString(),
      input: text,
      inputType: 'Text',
      features: data.features,
      detectedLanguage: data.language,
    };
  },

  analyzeEmail: (subject: string, body: string, sender = '') =>
    apiRequest<any>('/api/text/analyze/email', {
      method: 'POST',
      body: JSON.stringify({ subject, body, sender }),
    }),

  analyzeSMS: (message: string, sender = '') =>
    apiRequest<any>('/api/text/analyze/sms', {
      method: 'POST',
      body: JSON.stringify({ message, sender }),
    }),

  getHistory: (limit = 50, offset = 0) =>
    apiRequest<{ analyses: any[]; total: number }>(`/api/text/history?limit=${limit}&offset=${offset}`),

  getStats: () =>
    apiRequest<any>('/api/text/stats'),
};

// ============================================
// Network Monitoring APIs
// ============================================
export interface NetworkStats {
  upload_speed: number;
  download_speed: number;
  total_bytes_sent: number;
  total_bytes_recv: number;
  active_connections: number;
}

export interface NetworkAlert {
  id: number;
  alert_type: string;
  severity: 'High' | 'Medium' | 'Low';
  description: string;
  timestamp: string;
}

export const networkAPI = {
  getStatus: () =>
    apiRequest<{ monitor: any }>('/api/network/status'),

  getLiveStats: () =>
    apiRequest<{ live_stats: NetworkStats }>('/api/network/live-stats'),

  getInterfaces: () =>
    apiRequest<{ interfaces: any[] }>('/api/network/interfaces'),

  getAlerts: (limit = 50, unresolvedOnly = false, language = 'en') =>
    apiRequest<{ database_alerts: NetworkAlert[]; session_alerts: NetworkAlert[] }>(
      `/api/network/alerts?limit=${limit}&unresolved=${unresolvedOnly}&language=${language}`
    ),

  runSecurityScan: (language: string = 'en') =>
    apiRequest<{ message: string }>('/api/network/scan', {
      method: 'POST',
      body: JSON.stringify({ language })
    }),

  // إصلاح #9: إضافة start/stop endpoints
  startMonitoring: () =>
    apiRequest<{ message: string }>('/api/network/start', { method: 'POST' }),

  stopMonitoring: () =>
    apiRequest<{ message: string }>('/api/network/stop', { method: 'POST' }),

  analyzeTraffic: () =>
    apiRequest<any>('/api/network/analyze', { method: 'POST' }),

  getConnections: (limit = 50, analyze = false) =>
    apiRequest<{ connections: any[] }>(`/api/network/connections?limit=${limit}&analyze=${analyze}`),

  resolveAlert: (alertId: number) =>
    apiRequest<{ message: string }>(`/api/network/alerts/${alertId}/resolve`, { method: 'POST' }),

  getHistory: (limit = 50, offset = 0) =>
    apiRequest<any>(`/api/network/history?limit=${limit}&offset=${offset}`),
};

// ============================================
// Admin APIs
// ============================================

// إصلاح: البنية الصحيحة لـ /api/admin/stats
export interface AdminStatsResponse {
  users: { total: number; active: number; admin: number; new_today: number };
  analyses: {
    url: { total: number; phishing: number; safe: number; today: number; detection_rate: number };
    text: { total: number; phishing: number; safe: number; today: number; detection_rate: number };
    network: { total_alerts: number };
  };
  security: { blacklist_entries: number; pending_reports: number };
}

// إصلاح: البنية الصحيحة لـ /api/admin/stats/chart
export interface ChartDataResponse {
  period: string;
  days: number;
  url_analyses: { date: string; total: number; phishing: number }[];
  text_analyses: { date: string; total: number; phishing: number }[];
}

export const adminAPI = {
  getStats: () =>
    apiRequest<AdminStatsResponse>('/api/admin/stats'),

  getUsers: (page = 1, perPage = 20, search = '', role = '') => {
    let url = `/api/admin/users?page=${page}&per_page=${perPage}`;
    if (search) url += `&search=${encodeURIComponent(search)}`;
    if (role) url += `&role=${role}`;
    return apiRequest<{ users: any[]; total: number }>(url);
  },

  getUser: (userId: number) =>
    apiRequest<any>(`/api/admin/users/${userId}`),

  updateUser: (userId: number, data: { role?: string; is_active?: boolean }) =>
    apiRequest<{ message: string; user: any }>(`/api/admin/users/${userId}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    }),

  deleteUser: (userId: number) =>
    apiRequest<{ message: string }>(`/api/admin/users/${userId}`, { method: 'DELETE' }),

  getChartData: (chartType = 'daily') =>
    apiRequest<ChartDataResponse>(`/api/admin/stats/chart/${chartType}`),

  // Retraining — supports: reports (merged), dataset (full), incremental
  triggerRetrain: (mode: 'reports' | 'dataset' | 'incremental' = 'reports', language: 'en' | 'ar' = 'en') =>
    apiRequest<{ message: string; output: string }>('/api/admin/retrain', {
      method: 'POST',
      body: JSON.stringify({ mode, language }),
    }),

  // Model Registry — versions & rollback
  getModelVersions: () =>
    apiRequest<{ versions: any[]; active_version: string | null; total: number }>('/api/admin/model/versions'),

  rollbackModel: (version: string) =>
    apiRequest<{ message: string; restored_files: string[]; new_version: string }>('/api/admin/model/rollback', {
      method: 'POST',
      body: JSON.stringify({ version }),
    }),

  // Data Drift Monitoring
  getDriftReport: () =>
    apiRequest<{ latest: any; history: any[]; total_reports: number }>('/api/admin/model/drift'),

  // Blacklist management
  getBlacklist: (page = 1, perPage = 50, type = '') => {
    let url = `/api/admin/blacklist?page=${page}&per_page=${perPage}`;
    if (type) url += `&type=${type}`;
    return apiRequest<{ entries: any[]; total: number }>(url);
  },

  addToBlacklist: (content: string, contentType: string, reason: string) =>
    apiRequest<{ message: string; entry: any }>('/api/admin/blacklist', {
      method: 'POST',
      body: JSON.stringify({ content, content_type: contentType, reason }),
    }),

  removeFromBlacklist: (entryId: number) =>
    apiRequest<{ message: string }>(`/api/admin/blacklist/${entryId}`, { method: 'DELETE' }),

  // Reports management — with optional status filter
  getReports: (page = 1, perPage = 20, status = '') => {
    let url = `/api/admin/reports?page=${page}&per_page=${perPage}`;
    if (status) url += `&status=${status}`;
    return apiRequest<{ reports: any[]; total: number; counts?: any }>(url);
  },

  processReport: (reportId: number, action: string, addToBlacklist = false) =>
    apiRequest<{ message: string }>(`/api/admin/reports/${reportId}/process`, {
      method: 'POST',
      body: JSON.stringify({ action, add_to_blacklist: addToBlacklist }),
    }),

  // System logs
  getLogs: (page = 1, perPage = 50, level = '', module = '') => {
    let url = `/api/admin/logs?page=${page}&per_page=${perPage}`;
    if (level) url += `&level=${level}`;
    if (module) url += `&module=${module}`;
    return apiRequest<{ logs: any[]; total: number }>(url);
  },
};

// ============================================
// Health Check
// ============================================
export const healthAPI = {
  check: () => apiRequest<{ status: string }>('/api/health'),
};

// ============================================
// Auth Helpers
// ============================================
export const authHelpers = {
  isAuthenticated: (): boolean => !!localStorage.getItem('access_token'),

  getUser: () => {
    const user = localStorage.getItem('user');
    return user ? JSON.parse(user) : null;
  },

  isAdmin: (): boolean => {
    const user = authHelpers.getUser();
    return user?.role === 'admin';
  },

  setAuth: (accessToken: string, user: any): void => {
    localStorage.setItem('access_token', accessToken);
    localStorage.setItem('user', JSON.stringify(user));
  },

  clearAuth: (): void => {
    localStorage.removeItem('access_token');
    localStorage.removeItem('user');
  },
};

// ============================================
// Content Analysis (unified for Analysis page)
// ============================================
export const analyzeContent = async (
  input: string,
  type: 'URL' | 'Text',
  language: 'en' | 'ar'
): Promise<AnalysisResult> => {
  if (type === 'URL') {
    return urlAPI.analyze(input, language);
  } else {
    return textAPI.analyze(input, language);
  }
};
