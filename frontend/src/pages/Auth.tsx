import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Loader2, AlertCircle } from 'lucide-react';
import { authAPI, authHelpers } from '../services/apiService';
import { useApp } from '../context/AppContext';

interface AuthProps {
  onLogin: (role: 'user' | 'admin') => void;
}

const Auth: React.FC<AuthProps> = ({ onLogin }) => {
  const [isRegister, setIsRegister] = useState(false);
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();
  const { language, t } = useApp();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      let response;

      if (isRegister) {
        if (!username.trim()) {
          setError(language === 'ar' ? 'اسم المستخدم مطلوب' : 'Username is required');
          setLoading(false);
          return;
        }
        response = await authAPI.register(username, email, password, language);
      } else {
        response = await authAPI.login(email, password, language);
      }

      // Save auth data
      authHelpers.setAuth(response.access_token, response.user);

      // Trigger login callback
      const role = response.user.role === 'admin' ? 'admin' : 'user';
      onLogin(role);

      // Navigate based on role
      navigate(role === 'admin' ? '/admin' : '/analysis');

    } catch (err: any) {
      console.error('Auth error:', err);
      setError(
        err.message ||
        (language === 'ar' ? 'حدث خطأ أثناء المصادقة' : 'Authentication error occurred')
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex items-center justify-center min-h-[calc(100vh-64px)] bg-gray-50 dark:bg-slate-900 px-4 transition-colors duration-300">
      <div className="w-full max-w-md bg-white dark:bg-slate-800 border border-gray-200 dark:border-slate-700 rounded-xl shadow-2xl p-8">
        <div className="flex flex-col items-center mb-8">
          <div className="bg-blue-600/20 p-3 rounded-full mb-4">
            <Shield className="h-10 w-10 text-blue-500" />
          </div>
          <h2 className="text-3xl font-bold text-slate-900 dark:text-white">
            {isRegister
              ? (language === 'ar' ? 'إنشاء حساب' : 'Create Account')
              : (language === 'ar' ? 'مرحباً بعودتك' : 'Welcome Back')
            }
          </h2>
          <p className="text-gray-500 dark:text-slate-400 mt-2">
            {language === 'ar' ? 'حماية Guardio Insight' : 'Guardio Insight Protection'}
          </p>
        </div>

        {/* Error Message */}
        {error && (
          <div className="mb-6 p-3 bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/20 rounded-lg text-red-700 dark:text-red-400 text-sm flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-6">
          {/* Username (only for register) */}
          {isRegister && (
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-slate-300 mb-2">
                {language === 'ar' ? 'اسم المستخدم' : 'Username'}
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required={isRegister}
                className="w-full bg-gray-50 dark:bg-slate-900 border border-gray-300 dark:border-slate-600 rounded-lg p-3 text-slate-900 dark:text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all"
                placeholder={language === 'ar' ? 'اسم المستخدم' : 'johndoe'}
              />
            </div>
          )}

          <div>
            <label className="block text-sm font-medium text-gray-700 dark:text-slate-300 mb-2">
              {language === 'ar' ? 'البريد الإلكتروني' : 'Email Address'}
            </label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              className="w-full bg-gray-50 dark:bg-slate-900 border border-gray-300 dark:border-slate-600 rounded-lg p-3 text-slate-900 dark:text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all"
              placeholder="you@example.com"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-700 dark:text-slate-300 mb-2">
              {language === 'ar' ? 'كلمة المرور' : 'Password'}
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              minLength={6}
              className="w-full bg-gray-50 dark:bg-slate-900 border border-gray-300 dark:border-slate-600 rounded-lg p-3 text-slate-900 dark:text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all"
              placeholder="••••••••"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-bold py-3 px-4 rounded-lg transition-all transform hover:scale-[1.02] flex items-center justify-center gap-2"
          >
            {loading && <Loader2 className="h-5 w-5 animate-spin" />}
            {isRegister
              ? (language === 'ar' ? 'إنشاء حساب' : 'Register')
              : (language === 'ar' ? 'تسجيل الدخول' : 'Sign In')
            }
          </button>
        </form>

        <div className="mt-6 text-center">
          <p className="text-gray-500 dark:text-slate-400 text-sm">
            {isRegister
              ? (language === 'ar' ? 'لديك حساب بالفعل؟' : "Already have an account?")
              : (language === 'ar' ? 'ليس لديك حساب؟' : "Don't have an account?")
            }
            <button
              onClick={() => { setIsRegister(!isRegister); setError(null); }}
              className="ml-2 rtl:mr-2 rtl:ml-0 text-blue-600 dark:text-blue-400 hover:text-blue-500 font-medium hover:underline"
            >
              {isRegister
                ? (language === 'ar' ? 'تسجيل الدخول' : 'Sign In')
                : (language === 'ar' ? 'إنشاء حساب' : 'Sign Up')
              }
            </button>
          </p>
        </div>
      </div>
    </div>
  );
};

export default Auth;