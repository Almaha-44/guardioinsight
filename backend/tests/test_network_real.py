import sys
sys.path.insert(0, '.')
from database.models import db, NetworkAlert, User
from app import app

with app.app_context():
    alerts = NetworkAlert.query.all()
    print(f'Total alerts in DB: {len(alerts)}')
    for a in alerts[:5]:
        print(f'  - {a.alert_type}: {a.severity} - {a.description[:60]}')
