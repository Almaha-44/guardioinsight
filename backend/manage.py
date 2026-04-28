"""
Database Management Script
"""
from app import create_app
from database.models import db, User, URLAnalysis, TextAnalysis, NetworkAlert, UserReport, Blacklist, SystemLog
import os


def init_db():
    """Initialize database"""
    app = create_app(os.getenv('FLASK_ENV', 'development'))
    with app.app_context():
        db.create_all()
        print("✅ Database tables created successfully!")


def create_admin():
    """Create admin user"""
    app = create_app(os.getenv('FLASK_ENV', 'development'))
    with app.app_context():
        # Check if admin exists
        admin = User.query.filter_by(username='admin').first()
        if admin:
            print("⚠️ Admin user already exists!")
            return
        
        # Create admin — password MUST come from env
        admin = User(
            username='admin',
            email='admin@guardio-insight.com',
            role='admin'
        )
        admin_password = os.getenv('ADMIN_PASSWORD')
        if not admin_password:
            print("❌ ERROR: ADMIN_PASSWORD environment variable is required!")
            print("   Set it before running: set ADMIN_PASSWORD=YourSecurePassword")
            return
        admin.set_password(admin_password)
        
        db.session.add(admin)
        db.session.commit()
        
        print("✅ Admin user created successfully!")
        print("   Username: admin")
        print("   Password: [from ADMIN_PASSWORD env variable]")


def seed_blacklist():
    """Seed blacklist with known phishing domains"""
    app = create_app(os.getenv('FLASK_ENV', 'development'))
    with app.app_context():
        known_phishing = [
            'phishing-example.tk',
            'fake-bank-login.ml',
            'secure-update.cf',
        ]
        
        for domain in known_phishing:
            if not Blacklist.query.filter_by(content=domain).first():
                entry = Blacklist(
                    content=domain,
                    content_type='domain',
                    reason='Known phishing domain'
                )
                db.session.add(entry)
        
        db.session.commit()
        print(f"✅ Added {len(known_phishing)} domains to blacklist!")


if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python manage.py [init_db|create_admin|seed_blacklist]")
        sys.exit(1)
    
    command = sys.argv[1]
    
    if command == 'init_db':
        init_db()
    elif command == 'create_admin':
        create_admin()
    elif command == 'seed_blacklist':
        seed_blacklist()
    else:
        print(f"Unknown command: {command}")
        sys.exit(1)
