"""
Database Models for Guardio Insight
"""
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(db.Model):
    """User model"""
    __tablename__ = 'users'
    
    user_id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    email = db.Column(db.String(100), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='user')  # user, admin
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_login = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)
    
    # Relationships
    url_analyses = db.relationship('URLAnalysis', backref='user', lazy='dynamic')
    text_analyses = db.relationship('TextAnalysis', backref='user', lazy='dynamic')
    network_alerts = db.relationship('NetworkAlert', backref='user', lazy='dynamic')
    reports = db.relationship('UserReport', backref='user', lazy='dynamic',
                               foreign_keys='UserReport.user_id')
    processed_reports = db.relationship('UserReport', backref='processed_by_user', lazy='dynamic',
                                        foreign_keys='UserReport.processed_by')
    
    def set_password(self, password):
        """Hash and set password"""
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        """Check password against hash"""
        return check_password_hash(self.password_hash, password)
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'user_id': self.user_id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_login': self.last_login.isoformat() if self.last_login else None,
            'is_active': self.is_active
        }


class URLAnalysis(db.Model):
    """URL Analysis results"""
    __tablename__ = 'url_analysis'
    
    analysis_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)
    url = db.Column(db.Text, nullable=False)
    prediction = db.Column(db.String(20), nullable=False)  # Safe, Phishing
    confidence = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(10))  # Low, Medium, High
    explanation = db.Column(db.Text)
    features = db.Column(db.JSON)
    source = db.Column(db.String(20))  # model, user, blacklist
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'analysis_id': self.analysis_id,
            'url': self.url,
            'prediction': self.prediction,
            'confidence': self.confidence,
            'severity': self.severity,
            'explanation': self.explanation,
            'features': self.features,
            'source': self.source,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


class TextAnalysis(db.Model):
    """Text/SMS/Email Analysis results"""
    __tablename__ = 'text_analysis'
    
    analysis_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)
    text_content = db.Column(db.Text, nullable=False)
    text_type = db.Column(db.String(20))  # email, sms, social
    prediction = db.Column(db.String(20), nullable=False)
    confidence = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(10))
    explanation = db.Column(db.Text)
    language = db.Column(db.String(10))  # en, ar
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'analysis_id': self.analysis_id,
            'text_type': self.text_type,
            'text_preview': (self.text_content[:200] + '...') if self.text_content and len(self.text_content) > 200 else self.text_content,
            'prediction': self.prediction,
            'confidence': self.confidence,
            'severity': self.severity,
            'explanation': self.explanation,
            'language': self.language,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


class NetworkAlert(db.Model):
    """Network monitoring alerts"""
    __tablename__ = 'network_alerts'
    
    alert_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)
    alert_type = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(10), nullable=False)
    description = db.Column(db.Text)
    network_data = db.Column(db.JSON)
    resolved = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    resolved_at = db.Column(db.DateTime)
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'alert_id': self.alert_id,
            'alert_type': self.alert_type,
            'severity': self.severity,
            'description': self.description,
            'network_data': self._sanitize_for_json(self.network_data),
            'resolved': bool(self.resolved) if self.resolved is not None else False,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'resolved_at': self.resolved_at.isoformat() if self.resolved_at else None
        }
    
    @staticmethod
    def _sanitize_for_json(obj):
        """Recursively convert numpy types to native Python types for JSON serialization"""
        if obj is None:
            return None
        try:
            import numpy as np
            if isinstance(obj, (np.bool_, )):
                return bool(obj)
            if isinstance(obj, (np.integer, )):
                return int(obj)
            if isinstance(obj, (np.floating, )):
                return float(obj)
            if isinstance(obj, np.ndarray):
                return obj.tolist()
        except ImportError:
            pass
        if isinstance(obj, dict):
            return {k: NetworkAlert._sanitize_for_json(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [NetworkAlert._sanitize_for_json(i) for i in obj]
        return obj


class UserReport(db.Model):
    """User feedback reports — persist after processing for retraining"""
    __tablename__ = 'user_reports'
    
    report_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)
    content = db.Column(db.Text, nullable=False)
    content_type = db.Column(db.String(20))  # url, text
    reported_label = db.Column(db.String(20), nullable=False)  # safe, phishing
    original_prediction = db.Column(db.String(20))
    status = db.Column(db.String(20), default='pending', index=True)  # pending, approved, rejected
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    processed_at = db.Column(db.DateTime, nullable=True)
    processed_by = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'report_id': self.report_id,
            'content': self.content,
            'content_type': self.content_type,
            'reported_label': self.reported_label,
            'original_prediction': self.original_prediction,
            'status': self.status,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'processed_at': self.processed_at.isoformat() if self.processed_at else None,
        }


class Blacklist(db.Model):
    """Blacklisted URLs/Domains"""
    __tablename__ = 'blacklist'
    
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, unique=True, nullable=False, index=True)
    content_type = db.Column(db.String(20))  # url, domain, keyword
    reason = db.Column(db.Text)
    added_by = db.Column(db.Integer, db.ForeignKey('users.user_id'))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'id': self.id,
            'content': self.content,
            'content_type': self.content_type,
            'reason': self.reason,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


class SystemLog(db.Model):
    """System activity logs"""
    __tablename__ = 'system_logs'
    
    log_id = db.Column(db.Integer, primary_key=True)
    log_level = db.Column(db.String(20))  # INFO, WARNING, ERROR
    module = db.Column(db.String(50))
    message = db.Column(db.Text)
    log_metadata = db.Column(db.JSON)  # Changed from 'metadata' to 'log_metadata'
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'log_id': self.log_id,
            'log_level': self.log_level,
            'module': self.module,
            'message': self.message,
            'log_metadata': self.log_metadata,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
