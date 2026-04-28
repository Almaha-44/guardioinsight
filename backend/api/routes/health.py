"""
Health Check Routes
"""
from flask import Blueprint, jsonify
from datetime import datetime, timezone

bp = Blueprint('health', __name__)


@bp.route('/health', methods=['GET'])
def health_check():
    """
    Health check endpoint
    Returns system status
    """
    return jsonify({
        'status': 'healthy',
        'service': 'Guardio Insight API',
        'version': '1.0.0',
        'timestamp': datetime.now(timezone.utc).isoformat()
    }), 200


@bp.route('/ping', methods=['GET'])
def ping():
    """Simple ping endpoint"""
    return jsonify({'message': 'pong'}), 200


@bp.route('/stats', methods=['GET'])
def public_stats():
    """
    Public statistics endpoint - NO AUTH REQUIRED
    Returns general system statistics for the landing page
    """
    try:
        from database.models import URLAnalysis, TextAnalysis, User
        
        # Get counts from database
        total_url_analyses = URLAnalysis.query.count()
        total_text_analyses = TextAnalysis.query.count()
        url_phishing = URLAnalysis.query.filter_by(prediction='Phishing').count()
        text_phishing = TextAnalysis.query.filter_by(prediction='Phishing').count()
        total_users = User.query.filter_by(is_active=True).count()
        
        return jsonify({
            'total_url_analyses': total_url_analyses,
            'total_text_analyses': total_text_analyses,
            'threats_detected': url_phishing + text_phishing,
            'total_users': total_users,
            'urls_scanned': total_url_analyses,  # Alias for frontend
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200
        
    except Exception as e:
        # Return zeros if database error
        return jsonify({
            'total_url_analyses': 0,
            'total_text_analyses': 0,
            'threats_detected': 0,
            'total_users': 0,
            'urls_scanned': 0,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200

