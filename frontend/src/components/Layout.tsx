import React from 'react';
import { Outlet, Link, useLocation } from 'react-router-dom';
import { Shield, LogIn, LogOut, Menu, X, Sun, Moon, Languages } from 'lucide-react';
import { useApp } from '../context/AppContext';

interface LayoutProps {
  isAuthenticated: boolean;
  isAdmin: boolean;
  onLogout: () => void;
}

const Layout: React.FC<LayoutProps> = ({ isAuthenticated, isAdmin, onLogout }) => {
  const [isMenuOpen, setIsMenuOpen] = React.useState(false);
  const location = useLocation();
  const { theme, toggleTheme, language, toggleLanguage, t } = useApp();

  const toggleMenu = () => setIsMenuOpen(!isMenuOpen);

  const isActive = (path: string) =>
    location.pathname === path
      ? "text-blue-600 dark:text-blue-400 font-bold"
      : "text-gray-600 dark:text-gray-300 hover:text-blue-600 dark:hover:text-white";

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-slate-900 text-slate-900 dark:text-slate-100 flex flex-col font-sans transition-colors duration-300">
      {/* Navbar */}
      <nav className="bg-white dark:bg-slate-800 border-b border-gray-200 dark:border-slate-700 sticky top-0 z-50 transition-colors duration-300">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16">
            <div className="flex items-center">
              <Link to="/" className="flex items-center gap-2">
                <Shield className="h-8 w-8 text-blue-600 dark:text-blue-500" />
                <span className="text-xl font-bold tracking-wider text-slate-900 dark:text-white">GUARDIO<span className="text-blue-600 dark:text-blue-500">INSIGHT</span></span>
              </Link>
            </div>

            {/* Desktop Menu */}
            <div className="hidden md:flex items-center gap-4">
              <div className="flex items-baseline space-x-4 space-x-reverse">
                <Link to="/" className={`px-3 py-2 rounded-md text-sm font-medium transition-colors ${isActive('/')}`}>{t('home')}</Link>
                <Link to="/analysis" className={`px-3 py-2 rounded-md text-sm font-medium transition-colors ${isActive('/analysis')}`}>{t('analysis')}</Link>
                <Link to="/network" className={`px-3 py-2 rounded-md text-sm font-medium transition-colors ${isActive('/network')}`}>{t('network')}</Link>

                {isAuthenticated && (
                  <Link to="/history" className={`px-3 py-2 rounded-md text-sm font-medium transition-colors ${isActive('/history')}`}>{t('history')}</Link>
                )}

                {isAuthenticated && isAdmin && (
                  <Link to="/admin" className={`px-3 py-2 rounded-md text-sm font-medium transition-colors ${isActive('/admin')}`}>{t('admin')}</Link>
                )}
              </div>

              {/* Toggles */}
              <div className="flex items-center gap-2 border-l dark:border-slate-700 pl-4 ml-4 rtl:border-l-0 rtl:border-r rtl:pl-0 rtl:mr-4 rtl:pr-4">
                <button onClick={toggleTheme} className="p-2 rounded-full hover:bg-gray-100 dark:hover:bg-slate-700 text-gray-500 dark:text-gray-400">
                  {theme === 'dark' ? <Sun className="h-5 w-5" /> : <Moon className="h-5 w-5" />}
                </button>
                <button onClick={toggleLanguage} className="p-2 rounded-full hover:bg-gray-100 dark:hover:bg-slate-700 text-gray-500 dark:text-gray-400 flex items-center gap-1 font-bold text-xs">
                  <Languages className="h-5 w-5" /> {language.toUpperCase()}
                </button>
              </div>

              {isAuthenticated ? (
                <button onClick={onLogout} className="flex items-center gap-1 bg-red-600 hover:bg-red-700 text-white px-4 py-2 rounded-md text-sm font-medium transition-colors">
                  <LogOut className="h-4 w-4" /> {t('logout')}
                </button>
              ) : (
                <Link to="/auth" className="flex items-center gap-1 bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-md text-sm font-medium transition-colors">
                  <LogIn className="h-4 w-4" /> {t('login')}
                </Link>
              )}
            </div>

            {/* Mobile Menu Button */}
            <div className="-mr-2 flex md:hidden gap-2">
              <button onClick={toggleTheme} className="p-2 rounded-full text-gray-400 hover:text-white">
                {theme === 'dark' ? <Sun className="h-5 w-5" /> : <Moon className="h-5 w-5" />}
              </button>
              <button onClick={toggleMenu} className="inline-flex items-center justify-center p-2 rounded-md text-gray-400 hover:text-white hover:bg-gray-700 focus:outline-none">
                {isMenuOpen ? <X className="h-6 w-6" /> : <Menu className="h-6 w-6" />}
              </button>
            </div>
          </div>
        </div>

        {/* Mobile Menu */}
        {isMenuOpen && (
          <div className="md:hidden bg-white dark:bg-slate-800 pb-3 px-2 pt-2 space-y-1 sm:px-3 shadow-lg border-b border-gray-200 dark:border-slate-700">
            <Link to="/" onClick={toggleMenu} className="text-gray-600 dark:text-gray-300 hover:text-blue-600 dark:hover:text-white block px-3 py-2 rounded-md text-base font-medium">{t('home')}</Link>
            <Link to="/analysis" onClick={toggleMenu} className="text-gray-600 dark:text-gray-300 hover:text-blue-600 dark:hover:text-white block px-3 py-2 rounded-md text-base font-medium">{t('analysis')}</Link>
            <Link to="/network" onClick={toggleMenu} className="text-gray-600 dark:text-gray-300 hover:text-blue-600 dark:hover:text-white block px-3 py-2 rounded-md text-base font-medium">{t('network')}</Link>

            <button onClick={toggleLanguage} className="w-full text-left rtl:text-right px-3 py-2 text-gray-600 dark:text-gray-300 font-medium hover:text-blue-600">
              {language === 'en' ? 'Switch to Arabic' : 'تغيير للإنجليزية'}
            </button>

            {isAuthenticated ? (
              <button onClick={() => { onLogout(); toggleMenu(); }} className="w-full text-left rtl:text-right text-red-500 hover:text-red-600 block px-3 py-2 rounded-md text-base font-medium">{t('logout')}</button>
            ) : (
              <Link to="/auth" onClick={toggleMenu} className="text-blue-600 dark:text-blue-400 hover:text-blue-500 block px-3 py-2 rounded-md text-base font-medium">{t('login')}</Link>
            )}
          </div>
        )}
      </nav>

      {/* Main Content */}
      <main className="flex-grow">
        <Outlet />
      </main>

      {/* Footer */}
      <footer className="bg-white dark:bg-slate-900 border-t border-gray-200 dark:border-slate-800 py-8 transition-colors duration-300">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col md:flex-row justify-between items-center text-gray-500 dark:text-slate-400 text-sm">
          <div className="mb-4 md:mb-0">
            <span className="font-bold text-gray-900 dark:text-slate-200">Guardio Insight</span> &copy; 2025-2026. {t('footer_rights')}
          </div>
          <div className="flex space-x-6 rtl:space-x-reverse">
            <a href="#" className="hover:text-blue-600 dark:hover:text-white transition-colors">{language === 'ar' ? 'سياسة الخصوصية' : 'Privacy Policy'}</a>
            <a href="#" className="hover:text-blue-600 dark:hover:text-white transition-colors">{language === 'ar' ? 'شروط الاستخدام' : 'Terms of Service'}</a>
            <a href="#" className="hover:text-blue-600 dark:hover:text-white transition-colors">{language === 'ar' ? 'اتصل بنا' : 'Contact'}</a>
          </div>
        </div>
      </footer>
    </div>
  );
};

export default Layout;