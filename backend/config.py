"""
Configuration settings for Guardio Insight Backend
"""
import os
from datetime import timedelta
from dotenv import load_dotenv

# Load environment variables
load_dotenv()


class Config:
    """Base configuration"""
    
    # Flask
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')
    DEBUG = False
    TESTING = False
    
    # Database — defaults to SQLite for local development
    # Set DATABASE_URL env var for PostgreSQL in production
    _basedir = os.path.abspath(os.path.dirname(__file__))
    SQLALCHEMY_DATABASE_URI = os.getenv(
        'DATABASE_URL',
        f'sqlite:///{os.path.join(_basedir, "instance", "guardio_insight.db")}'
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ECHO = False
    
    # Redis
    REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
    
    # JWT
    JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY', 'jwt-secret-key-change-in-production')
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=1)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=30)
    
    # CORS
    CORS_ORIGINS = os.getenv('CORS_ORIGINS', 'http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174').split(',')
    
    # Rate Limiting
    RATELIMIT_STORAGE_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
    RATELIMIT_DEFAULT = "100/hour"
    
    # ML Models
    URL_MODEL_PATH = os.getenv('URL_MODEL_PATH', 'ml_models/url_detector/xgboost_model.json')
    URL_SCALER_PATH = os.getenv('URL_SCALER_PATH', 'ml_models/url_detector/scaler.pkl')
    TEXT_MODEL_PATH = os.getenv('TEXT_MODEL_PATH', 'ml_models/text_detector/model')
    NETWORK_MODEL_PATH = os.getenv('NETWORK_MODEL_PATH', 'ml_models/network_monitor/anomaly_detector.pkl')
    
    # File Upload
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB
    UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER', 'uploads')
    
    # Logging
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')
    LOG_FILE = os.getenv('LOG_FILE', 'logs/guardio_insight.log')
    
    # Auto-Retraining Configuration
    RETRAINING_ENABLED = os.getenv('RETRAINING_ENABLED', 'true').lower() == 'true'
    RETRAINING_INTERVAL_DAYS = int(os.getenv('RETRAINING_INTERVAL_DAYS', '7'))  # Weekly by default
    RETRAINING_MIN_REPORTS = int(os.getenv('RETRAINING_MIN_REPORTS', '10'))  # Minimum reports needed
    
    # K-Means Configuration for Network Monitor
    KMEANS_ENABLED = os.getenv('KMEANS_ENABLED', 'true').lower() == 'true'
    KMEANS_BASELINE_SAMPLES = int(os.getenv('KMEANS_BASELINE_SAMPLES', '100'))  # Samples to collect
    KMEANS_CLUSTERS = int(os.getenv('KMEANS_CLUSTERS', '3'))  # Number of clusters
    KMEANS_MODEL_PATH = os.getenv('KMEANS_MODEL_PATH', 'ml_models/network_monitor/kmeans_model.pkl')


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    SQLALCHEMY_ECHO = False  # Set to True only for SQL debugging


class ProductionConfig(Config):
    """Production configuration — OWASP 2025 hardened"""
    DEBUG = False
    TESTING = False
    
    # Security: Force HTTPS cookies
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    REMEMBER_COOKIE_SECURE = True
    
    # Security: Enforce env vars for secrets (no defaults)
    SECRET_KEY = os.environ['SECRET_KEY']            # MUST be set
    JWT_SECRET_KEY = os.environ['JWT_SECRET_KEY']     # MUST be set
    
    # Security: JWT cookie settings
    JWT_COOKIE_SECURE = True
    JWT_COOKIE_CSRF_PROTECT = True
    
    # Database: production pool settings
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_size': 10,
        'pool_recycle': 3600,
        'pool_pre_ping': True,
    }
    
    # Logging: production level
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'WARNING')
    
    # Error handling: never expose details
    PROPAGATE_EXCEPTIONS = False


class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'


# Configuration dictionary
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
