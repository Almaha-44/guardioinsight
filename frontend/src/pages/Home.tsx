import React from 'react';
import { Link } from 'react-router-dom';
import { ShieldCheck, Search, Activity, Globe, Lock, BrainCircuit } from 'lucide-react';
import { useApp } from '../context/AppContext';

const Home: React.FC = () => {
  const { t } = useApp();

  return (
    <div className="flex flex-col">
      {/* Hero Section */}
      <div className="relative bg-gradient-to-br from-slate-100 via-white to-slate-200 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 pt-20 pb-32 overflow-hidden transition-colors duration-300">
        {/* إصلاح #5: إزالة صور picsum واستبدالها بتدرج SVG */}
        <div className="absolute inset-0">
          <div className="absolute inset-0 opacity-5 dark:opacity-10" style={{
            backgroundImage: `url("data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='none' fill-rule='evenodd'%3E%3Cg fill='%234f46e5' fill-opacity='0.15'%3E%3Cpath d='M36 34v-4h-2v4h-4v2h4v4h2v-4h4v-2h-4zm0-30V0h-2v4h-4v2h4v4h2V6h4V4h-4zM6 34v-4H4v4H0v2h4v4h2v-4h4v-2H6zM6 4V0H4v4H0v2h4v4h2V6h4V4H6z'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E")`,
          }}></div>
          <div className="absolute inset-0 bg-gradient-to-t from-white via-transparent to-transparent dark:from-slate-900"></div>
        </div>

        <div className="relative max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col items-center text-center">
          <div className="inline-flex items-center px-4 py-2 rounded-full border border-blue-500/30 bg-blue-500/10 text-blue-600 dark:text-blue-400 text-sm font-medium mb-8">
            <ShieldCheck className="h-4 w-4 mr-2" />
            {t('hero_badge')}
          </div>
          <h1 className="text-4xl md:text-6xl font-extrabold text-slate-900 dark:text-white tracking-tight mb-6">
            Guardio <span className="text-blue-600 dark:text-blue-500">Insight</span>
          </h1>
          <p className="max-w-2xl text-xl text-gray-600 dark:text-slate-300 mb-10">
            {t('hero_desc')}
          </p>
          <div className="flex flex-col sm:flex-row gap-4">
            <Link to="/analysis" className="inline-flex items-center justify-center px-8 py-3 border border-transparent text-base font-medium rounded-lg text-white bg-blue-600 hover:bg-blue-700 md:py-4 md:text-lg md:px-10 shadow-lg shadow-blue-500/30 transition-all hover:scale-105">
              {t('btn_start')}
            </Link>
            <Link to="/network" className="inline-flex items-center justify-center px-8 py-3 border border-gray-300 dark:border-slate-600 text-base font-medium rounded-lg text-gray-700 dark:text-slate-200 bg-white dark:bg-slate-800 hover:bg-gray-50 dark:hover:bg-slate-700 md:py-4 md:text-lg md:px-10 transition-all">
              {t('btn_monitor')}
            </Link>
          </div>
        </div>
      </div>

      {/* Features Section - إصلاح #6: كل النصوص مترجمة */}
      <div className="py-20 bg-white dark:bg-slate-900 transition-colors duration-300">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center mb-16">
            <h2 className="text-base text-blue-600 dark:text-blue-500 font-semibold tracking-wide uppercase">{t('features_label')}</h2>
            <p className="mt-2 text-3xl leading-8 font-extrabold tracking-tight text-slate-900 dark:text-white sm:text-4xl">
              {t('features_title')}
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
            <div className="p-6 bg-gray-50 dark:bg-slate-800 rounded-xl border border-gray-200 dark:border-slate-700 hover:border-blue-500/50 transition-colors shadow-sm dark:shadow-none">
              <div className="w-12 h-12 bg-blue-500/20 rounded-lg flex items-center justify-center mb-4">
                <BrainCircuit className="h-6 w-6 text-blue-600 dark:text-blue-400" />
              </div>
              <h3 className="text-xl font-bold text-slate-900 dark:text-white mb-2">{t('feature_url_title')}</h3>
              <p className="text-gray-600 dark:text-slate-400">{t('feature_url_desc')}</p>
            </div>

            <div className="p-6 bg-gray-50 dark:bg-slate-800 rounded-xl border border-gray-200 dark:border-slate-700 hover:border-blue-500/50 transition-colors shadow-sm dark:shadow-none">
              <div className="w-12 h-12 bg-purple-500/20 rounded-lg flex items-center justify-center mb-4">
                <Search className="h-6 w-6 text-purple-600 dark:text-purple-400" />
              </div>
              <h3 className="text-xl font-bold text-slate-900 dark:text-white mb-2">{t('feature_text_title')}</h3>
              <p className="text-gray-600 dark:text-slate-400">{t('feature_text_desc')}</p>
            </div>

            <div className="p-6 bg-gray-50 dark:bg-slate-800 rounded-xl border border-gray-200 dark:border-slate-700 hover:border-blue-500/50 transition-colors shadow-sm dark:shadow-none">
              <div className="w-12 h-12 bg-green-500/20 rounded-lg flex items-center justify-center mb-4">
                <Activity className="h-6 w-6 text-green-600 dark:text-green-400" />
              </div>
              <h3 className="text-xl font-bold text-slate-900 dark:text-white mb-2">{t('feature_network_title')}</h3>
              <p className="text-gray-600 dark:text-slate-400">{t('feature_network_desc')}</p>
            </div>
          </div>
        </div>
      </div>

      {/* Info Section - إصلاح #5 + #6 */}
      <div className="py-20 bg-gray-50 dark:bg-slate-800 transition-colors duration-300">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
          <div>
            <h2 className="text-3xl font-bold text-slate-900 dark:text-white mb-6">{t('why_title')}</h2>
            <div className="space-y-4">
              <div className="flex items-start">
                <Globe className="h-6 w-6 text-blue-600 dark:text-blue-500 mt-1 mr-4 shrink-0 rtl:mr-0 rtl:ml-4" />
                <div>
                  <h4 className="text-lg font-semibold text-slate-900 dark:text-white">{t('why_bilingual_title')}</h4>
                  <p className="text-gray-600 dark:text-slate-400">{t('why_bilingual_desc')}</p>
                </div>
              </div>
              <div className="flex items-start">
                <Lock className="h-6 w-6 text-blue-600 dark:text-blue-500 mt-1 mr-4 shrink-0 rtl:mr-0 rtl:ml-4" />
                <div>
                  <h4 className="text-lg font-semibold text-slate-900 dark:text-white">{t('why_privacy_title')}</h4>
                  <p className="text-gray-600 dark:text-slate-400">{t('why_privacy_desc')}</p>
                </div>
              </div>
              <div className="flex items-start">
                <ShieldCheck className="h-6 w-6 text-blue-600 dark:text-blue-500 mt-1 mr-4 shrink-0 rtl:mr-0 rtl:ml-4" />
                <div>
                  <h4 className="text-lg font-semibold text-slate-900 dark:text-white">{t('why_realtime_title')}</h4>
                  <p className="text-gray-600 dark:text-slate-400">{t('why_realtime_desc')}</p>
                </div>
              </div>
            </div>
          </div>
          {/* إصلاح #5: استبدال صورة picsum بتصميم SVG محلي */}
          <div className="relative h-64 lg:h-96 rounded-2xl overflow-hidden shadow-2xl border border-gray-200 dark:border-slate-600 bg-gradient-to-br from-blue-600 via-indigo-600 to-purple-700 flex items-center justify-center">
            <div className="text-center text-white p-8">
              <ShieldCheck className="h-20 w-20 mx-auto mb-4 opacity-80" />
              <h3 className="text-2xl font-bold mb-2">Guardio Insight</h3>
              <p className="text-blue-200 text-sm">{t('hero_badge')}</p>
            </div>
            <div className="absolute inset-0 bg-gradient-to-t from-black/20 to-transparent"></div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Home;