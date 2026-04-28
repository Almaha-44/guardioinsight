/**
 * Guardio Insight - Main App Component
 * Production-Ready with Backend Integration
 */
import React, { useState, useEffect } from 'react';
import { HashRouter, Routes, Route, Navigate } from 'react-router-dom';
import Layout from './components/Layout';
import Home from './pages/Home';
import Analysis from './pages/Analysis';
import NetworkMonitor from './pages/NetworkMonitor';
import History from './pages/History';
import AdminDashboard from './pages/AdminDashboard';
import Auth from './pages/Auth';
import { AppProvider } from './context/AppContext';
import { authHelpers } from './services/apiService';

const App: React.FC = () => {
    const [isAuthenticated, setIsAuthenticated] = useState<boolean>(false);
    const [isAdmin, setIsAdmin] = useState<boolean>(false);

    // Check authentication status on load
    useEffect(() => {
        const checkAuth = () => {
            const authenticated = authHelpers.isAuthenticated();
            setIsAuthenticated(authenticated);
            if (authenticated) {
                setIsAdmin(authHelpers.isAdmin());
            }
        };

        checkAuth();

        // Listen for storage changes (for multi-tab support)
        window.addEventListener('storage', checkAuth);
        return () => window.removeEventListener('storage', checkAuth);
    }, []);

    const handleLogin = (role: 'user' | 'admin') => {
        setIsAuthenticated(true);
        if (role === 'admin') setIsAdmin(true);
    };

    const handleLogout = () => {
        authHelpers.clearAuth();
        setIsAuthenticated(false);
        setIsAdmin(false);
    };

    return (
        <AppProvider>
            <HashRouter>
                <Routes>
                    <Route path="/" element={<Layout isAuthenticated={isAuthenticated} isAdmin={isAdmin} onLogout={handleLogout} />}>
                        <Route index element={<Home />} />
                        <Route path="analysis" element={<Analysis />} />
                        <Route path="network" element={<NetworkMonitor />} />
                        <Route path="history" element={isAuthenticated ? <History /> : <Navigate to="/auth" replace />} />
                        <Route path="admin" element={isAuthenticated && isAdmin ? <AdminDashboard /> : <Navigate to="/auth" replace />} />
                        <Route path="auth" element={<Auth onLogin={handleLogin} />} />
                    </Route>
                </Routes>
            </HashRouter>
        </AppProvider>
    );
};

export default App;
