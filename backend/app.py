"""
Guardio Insight - Main Application Entry Point
Using Application Factory Pattern
"""
from flask import Flask
from flask_cors import CORS
from flask_migrate import Migrate
from flask_jwt_extended import JWTManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from redis import Redis
import logging
from logging.handlers import RotatingFileHandler
import os

from config import config
from database.models import db
from scheduler import get_scheduler

# Initialize extensions
migrate = Migrate()
jwt = JWTManager()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per minute", "5000 per hour"]
)


def create_app(config_name='default'):
    """
    Application Factory Pattern
    Creates and configures the Flask application
    """
    app = Flask(__name__)
    
    # Load configuration
    app.config.from_object(config[config_name])
    
    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    jwt.init_app(app)
    limiter.init_app(app)
    
    # Configure CORS — use allowed origins from config (not "*")
    CORS(app, resources={
        r"/api/*": {
            "origins": app.config.get('CORS_ORIGINS', ['http://localhost:5173']),
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
            "supports_credentials": True
        }
    })
    
    # Initialize Redis (with fallback for development without Redis)
    try:
        redis_client = Redis.from_url(app.config['REDIS_URL'])
        redis_client.ping()  # Test connection
        app.redis = redis_client
    except Exception as e:
        app.logger.warning(f"Redis not available ({e}), using in-memory fallback. Token blacklisting will not persist across restarts.")
        # Simple in-memory fallback for development
        class FakeRedis:
            def __init__(self):
                self._store = {}
            def get(self, key):
                import time
                item = self._store.get(key)
                if item and item['expires'] > time.time():
                    return item['value']
                return None
            def setex(self, key, ttl, value):
                import time
                self._store[key] = {'value': value, 'expires': time.time() + ttl}
        app.redis = FakeRedis()
    
    # JWT Token Blacklisting via Redis (OWASP 2025)
    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(jwt_header, jwt_payload):
        jti = jwt_payload['jti']
        token_in_redis = app.redis.get(f'blacklist:{jti}')
        return token_in_redis is not None
    
    # Security Headers (OWASP 2025)
    @app.after_request
    def add_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        if not app.debug:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
            response.headers['Content-Security-Policy'] = "default-src 'self'"
        return response
    
    # Setup logging
    setup_logging(app)
    
    # Register blueprints
    register_blueprints(app)
    
    # Register error handlers
    register_error_handlers(app)
    
    # Initialize database schema
    # SQLite: use create_all() directly (no migration needed for local dev)
    # PostgreSQL: use Flask-Migrate (Alembic) for production
    with app.app_context():
        db_uri = app.config.get('SQLALCHEMY_DATABASE_URI', '')
        if 'sqlite' in db_uri:
            # Ensure instance directory exists for SQLite
            os.makedirs('instance', exist_ok=True)
            db.create_all()
            app.logger.info('SQLite database initialized (tables created)')
        else:
            # PostgreSQL — use migrations
            from flask_migrate import upgrade as _upgrade
            try:
                _upgrade()
            except Exception as e:
                app.logger.warning(f"Flask-Migrate upgrade failed ({e}), falling back to create_all()")
                db.create_all()
    
    # Initialize and start scheduler
    if app.config.get('RETRAINING_ENABLED', True):
        scheduler = get_scheduler()
        scheduler.init_app(app)
        scheduler.start()
        app.logger.info('Auto-retraining scheduler started')
    
    app.logger.info('Guardio Insight application started')
    
    return app


def auto_migrate_db(app, db):
    """
    Auto-migrate database schema on startup.
    
    Compares SQLAlchemy model columns with actual database columns
    and adds any missing columns via ALTER TABLE. This ensures the
    database stays in sync with the models without manual migrations.
    
    Works automatically for anyone who clones the repo — no manual
    steps needed. Safe to run multiple times (idempotent).
    """
    import sqlite3
    
    db_uri = app.config.get('SQLALCHEMY_DATABASE_URI', '')
    if 'sqlite' not in db_uri:
        return  # Only auto-migrate SQLite databases
    
    # Extract database file path from URI
    db_path = db_uri.replace('sqlite:///', '').replace('sqlite://', '')
    if not db_path or not os.path.exists(db_path):
        # Try instance path (Flask default)
        db_path = os.path.join(app.instance_path, db_path) if db_path else None
        if not db_path or not os.path.exists(db_path):
            app.logger.info('Auto-migrate: No existing database found, create_all() handled it.')
            return
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    migrated = 0
    
    try:
        for model in db.Model.__subclasses__():
            table_name = model.__tablename__
            
            # Check if table exists
            cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                (table_name,)
            )
            if not cursor.fetchone():
                continue  # New table — create_all() already handled it
            
            # Get existing columns in the actual database
            cursor.execute(f"PRAGMA table_info({table_name})")
            existing_cols = {row[1] for row in cursor.fetchall()}
            
            # Get columns defined in the SQLAlchemy model
            for col_name, column in model.__table__.columns.items():
                if col_name not in existing_cols:
                    # Build column type for SQLite
                    col_type = _sqlalchemy_type_to_sqlite(column.type)
                    default = ''
                    if column.default is not None:
                        if hasattr(column.default, 'arg') and isinstance(column.default.arg, (str, int, float, bool)):
                            val = column.default.arg
                            if isinstance(val, str):
                                default = f" DEFAULT '{val}'"
                            elif isinstance(val, bool):
                                default = f" DEFAULT {1 if val else 0}"
                            else:
                                default = f" DEFAULT {val}"
                    
                    sql = f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}{default}"
                    cursor.execute(sql)
                    migrated += 1
                    app.logger.info(f"Auto-migrate: Added column '{col_name}' to '{table_name}'")
        
        if migrated:
            conn.commit()
            app.logger.info(f"Auto-migrate: Added {migrated} missing column(s)")
        else:
            app.logger.debug("Auto-migrate: Schema is up to date")
    
    except Exception as e:
        app.logger.error(f"Auto-migrate error: {e}")
    finally:
        conn.close()


def _sqlalchemy_type_to_sqlite(sa_type):
    """Convert SQLAlchemy column type to SQLite type string."""
    type_name = type(sa_type).__name__.upper()
    type_map = {
        'INTEGER': 'INTEGER',
        'SMALLINTEGER': 'INTEGER',
        'BIGINTEGER': 'INTEGER',
        'FLOAT': 'REAL',
        'NUMERIC': 'REAL',
        'STRING': f'VARCHAR({getattr(sa_type, "length", 255) or 255})',
        'TEXT': 'TEXT',
        'BOOLEAN': 'BOOLEAN',
        'DATETIME': 'DATETIME',
        'DATE': 'DATE',
        'TIME': 'TIME',
        'JSON': 'TEXT',  # SQLite stores JSON as TEXT
        'BLOB': 'BLOB',
    }
    return type_map.get(type_name, 'TEXT')


def setup_logging(app):
    """Configure application logging"""
    if not app.debug and not app.testing:
        # Create logs directory if it doesn't exist
        if not os.path.exists('logs'):
            os.mkdir('logs')
        
        # File handler
        file_handler = RotatingFileHandler(
            app.config['LOG_FILE'],
            maxBytes=10240000,
            backupCount=10
        )
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'
        ))
        file_handler.setLevel(logging.INFO)
        app.logger.addHandler(file_handler)
        
        app.logger.setLevel(logging.INFO)
        app.logger.info('Guardio Insight startup')


def register_blueprints(app):
    """Register application blueprints"""
    from api.routes import auth, url_analysis, text_analysis, network, admin, health
    
    # Register blueprints with URL prefix
    app.register_blueprint(health.bp, url_prefix='/api')
    app.register_blueprint(auth.bp, url_prefix='/api/auth')
    app.register_blueprint(url_analysis.bp, url_prefix='/api/url')
    app.register_blueprint(text_analysis.bp, url_prefix='/api/text')
    app.register_blueprint(network.bp, url_prefix='/api/network')
    app.register_blueprint(admin.bp, url_prefix='/api/admin')


def register_error_handlers(app):
    """Register error handlers"""
    
    @app.route('/')
    def index():
        """Root endpoint - API information"""
        return {
            'service': 'Guardio Insight API',
            'version': '1.0.0',
            'status': 'running',
            'endpoints': {
                'health': '/api/health',
                'authentication': {
                    'register': 'POST /api/auth/register',
                    'login': 'POST /api/auth/login',
                    'me': 'GET /api/auth/me',
                    'refresh': 'POST /api/auth/refresh',
                    'logout': 'POST /api/auth/logout',
                    'change_password': 'POST /api/auth/change-password'
                },
                'url_analysis': {
                    'analyze': 'POST /api/url/analyze',
                    'history': 'GET /api/url/history',
                    'details': 'GET /api/url/history/:id',
                    'report': 'POST /api/url/report',
                    'stats': 'GET /api/url/stats'
                },
                'text_analysis': {
                    'analyze': 'POST /api/text/analyze',
                    'analyze_email': 'POST /api/text/analyze/email',
                    'analyze_sms': 'POST /api/text/analyze/sms',
                    'history': 'GET /api/text/history (auth required)',
                    'stats': 'GET /api/text/stats (auth required)'
                },
                'network': {
                    'status': 'GET /api/network/status (auth required)',
                    'interfaces': 'GET /api/network/interfaces (auth required)',
                    'stats': 'GET /api/network/stats (auth required)',
                    'connections': 'GET /api/network/connections (auth required)',
                    'start': 'POST /api/network/start (auth required)',
                    'stop': 'POST /api/network/stop (auth required)',
                    'analyze': 'POST /api/network/analyze (auth required)',
                    'scan': 'POST /api/network/scan (auth required)',
                    'alerts': 'GET /api/network/alerts (auth required)'
                },
                'admin': {
                    'users': 'GET /api/admin/users (admin required)',
                    'stats': 'GET /api/admin/stats (admin required)',
                    'blacklist': 'GET/POST /api/admin/blacklist (admin required)',
                    'reports': 'GET /api/admin/reports (admin required)',
                    'retrain': 'POST /api/admin/retrain (admin required)',
                    'model_versions': 'GET /api/admin/model/versions (admin required)',
                    'model_rollback': 'POST /api/admin/model/rollback (admin required)',
                    'drift': 'GET /api/admin/model/drift (admin required)'
                }
            },
            'documentation': 'See TESTING_GUIDE.md for detailed API documentation'
        }, 200
    
    @app.errorhandler(404)
    def not_found_error(error):
        return {'error': 'Resource not found'}, 404
    
    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return {'error': 'Internal server error'}, 500
    
    @app.errorhandler(429)
    def ratelimit_handler(e):
        return {'error': 'Rate limit exceeded'}, 429


# Create application instance
app = create_app(os.getenv('FLASK_ENV', 'development'))


if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=int(os.getenv('FLASK_RUN_PORT', 5001)),
        debug=app.config['DEBUG']
    )
