"""
Text Analysis Routes - Guardio Insight
Handles text/email/SMS phishing detection
"""
from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity
from datetime import datetime

from database.models import TextAnalysis, User, db
from ml_models.text_analyzer import get_text_analyzer

bp = Blueprint('text_analysis', __name__)


@bp.route('/analyze', methods=['POST'])
def analyze_text():
    """
    Analyze text for phishing/social engineering
    
    Request Body:
    {
        "text": "string",
        "text_type": "email" | "sms" | "social" | "general" (optional)
    }
    
    Returns:
        Analysis result with prediction, confidence, and explanation
    """
    try:
        data = request.get_json()
        
        if not data or 'text' not in data:
            return jsonify({'error': 'Text is required'}), 400
        
        text = data['text'].strip()
        text_type = data.get('text_type', 'general')
        
        if not text:
            return jsonify({'error': 'Text cannot be empty'}), 400
        
        if len(text) < 10:
            return jsonify({'error': 'Text too short for analysis (minimum 10 characters)'}), 400
        
        if len(text) > 10000:
            return jsonify({'error': 'Text too long (maximum 10000 characters)'}), 400
        
        # Validate text_type
        valid_types = ['email', 'sms', 'social', 'general']
        if text_type not in valid_types:
            text_type = 'general'
        
        # Get user ID if authenticated (optional)
        user_id = None
        try:
            from flask_jwt_extended import verify_jwt_in_request
            verify_jwt_in_request(optional=True)
            user_id = get_jwt_identity()
        except:
            pass
        
        # Get analyzer and predict
        analyzer = get_text_analyzer()
        prediction, confidence, features = analyzer.predict(text, text_type)
        
        # Get severity and explanations
        # Bug fix: read language from request (user's UI preference), not from detected text language
        severity = analyzer.get_severity(confidence, prediction)
        language = data.get('language', features.get('language', 'en'))
        explanation = analyzer.explain_prediction(features, prediction, language)
        recommendations = analyzer.get_recommendations(prediction, severity, language)
        
        # Prepare result
        result = {
            'text_preview': text[:200] + '...' if len(text) > 200 else text,
            'text_type': text_type,
            'prediction': prediction,
            'confidence': confidence,
            'severity': severity,
            'language': language,
            'explanation': explanation,
            'recommendations': recommendations,
            'features': {
                'word_count': features['word_count'],
                'keyword_count': features['keyword_count'],
                'keywords_found': features['keywords_found'],
                'urgency_indicators': features['urgency_indicators'],
                'url_count': features['url_count'],
                'has_money_mention': features['has_money_mention'],
                'has_personal_info_request': features['has_personal_info_request']
            },
            'source': 'ai_model'
        }
        
        # Save to database
        try:
            analysis = TextAnalysis(
                user_id=user_id,
                text_content=text[:5000],  # Limit stored text
                text_type=text_type,
                prediction=prediction,
                confidence=confidence,
                severity=severity,
                explanation=explanation,
                language=language
            )
            db.session.add(analysis)
            db.session.commit()
            result['analysis_id'] = analysis.analysis_id
        except Exception as db_error:
            current_app.logger.error(f"Database error: {str(db_error)}")
            db.session.rollback()
        
        return jsonify(result), 200
        
    except Exception as e:
        current_app.logger.error(f"Error analyzing text: {str(e)}")
        return jsonify({'error': 'Internal server error', 'details': str(e)}), 500


@bp.route('/analyze/email', methods=['POST'])
def analyze_email():
    """
    Analyze email content for phishing
    
    Request Body:
    {
        "subject": "string" (optional),
        "body": "string",
        "sender": "string" (optional)
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'body' not in data:
            return jsonify({'error': 'Email body is required'}), 400
        
        # Combine email parts for analysis
        parts = []
        if data.get('subject'):
            parts.append(f"Subject: {data['subject']}")
        if data.get('sender'):
            parts.append(f"From: {data['sender']}")
        parts.append(data['body'])
        
        combined_text = "\n".join(parts)
        
        # Analyze
        analyzer = get_text_analyzer()
        prediction, confidence, features = analyzer.predict(combined_text, 'email')
        
        severity = analyzer.get_severity(confidence, prediction)
        language = features.get('language', 'en')
        explanation = analyzer.explain_prediction(features, prediction, language)
        recommendations = analyzer.get_recommendations(prediction, severity, language)
        
        result = {
            'email_subject': data.get('subject', ''),
            'email_sender': data.get('sender', ''),
            'text_type': 'email',
            'prediction': prediction,
            'confidence': confidence,
            'severity': severity,
            'language': language,
            'explanation': explanation,
            'recommendations': recommendations,
            'features': {
                'word_count': features['word_count'],
                'keyword_count': features['keyword_count'],
                'keywords_found': features['keywords_found'],
                'urgency_indicators': features['urgency_indicators'],
                'url_count': features['url_count'],
                'urls_found': features.get('urls_found', []),
                'has_money_mention': features['has_money_mention'],
                'has_personal_info_request': features['has_personal_info_request']
            }
        }
        
        return jsonify(result), 200
        
    except Exception as e:
        current_app.logger.error(f"Error analyzing email: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/analyze/sms', methods=['POST'])
def analyze_sms():
    """
    Analyze SMS message for smishing
    
    Request Body:
    {
        "message": "string",
        "sender": "string" (optional)
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'message' not in data:
            return jsonify({'error': 'SMS message is required'}), 400
        
        message = data['message'].strip()
        
        if len(message) < 5:
            return jsonify({'error': 'Message too short'}), 400
        
        # Analyze
        analyzer = get_text_analyzer()
        prediction, confidence, features = analyzer.predict(message, 'sms')
        
        severity = analyzer.get_severity(confidence, prediction)
        language = features.get('language', 'en')
        explanation = analyzer.explain_prediction(features, prediction, language)
        recommendations = analyzer.get_recommendations(prediction, severity, language)
        
        result = {
            'message_preview': message[:100] + '...' if len(message) > 100 else message,
            'sender': data.get('sender', 'Unknown'),
            'text_type': 'sms',
            'prediction': prediction,
            'confidence': confidence,
            'severity': severity,
            'language': language,
            'explanation': explanation,
            'recommendations': recommendations,
            'features': {
                'word_count': features['word_count'],
                'keyword_count': features['keyword_count'],
                'url_count': features['url_count'],
                'urls_found': features.get('urls_found', []),
                'has_money_mention': features['has_money_mention']
            }
        }
        
        return jsonify(result), 200
        
    except Exception as e:
        current_app.logger.error(f"Error analyzing SMS: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/history', methods=['GET'])
@jwt_required()
def get_history():
    """
    Get user's text analysis history
    
    Query Parameters:
        - limit: Number of results (default: 50)
        - offset: Pagination offset (default: 0)
        - text_type: Filter by type (optional)
    """
    try:
        user_id = get_jwt_identity()
        
        limit = request.args.get('limit', 50, type=int)
        offset = request.args.get('offset', 0, type=int)
        text_type = request.args.get('text_type', None)
        
        limit = min(limit, 100)
        
        query = TextAnalysis.query.filter_by(user_id=user_id)
        
        if text_type:
            query = query.filter_by(text_type=text_type)
        
        analyses = query.order_by(TextAnalysis.created_at.desc())\
            .limit(limit)\
            .offset(offset)\
            .all()
        
        total = query.count()
        
        return jsonify({
            'analyses': [analysis.to_dict() for analysis in analyses],
            'total': total,
            'limit': limit,
            'offset': offset
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error fetching history: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/stats', methods=['GET'])
@jwt_required()
def get_stats():
    """
    Get user's text analysis statistics
    """
    try:
        user_id = get_jwt_identity()
        
        total = TextAnalysis.query.filter_by(user_id=user_id).count()
        safe = TextAnalysis.query.filter_by(user_id=user_id, prediction='Safe').count()
        phishing = TextAnalysis.query.filter_by(user_id=user_id, prediction='Phishing').count()
        
        # Count by type
        email_count = TextAnalysis.query.filter_by(user_id=user_id, text_type='email').count()
        sms_count = TextAnalysis.query.filter_by(user_id=user_id, text_type='sms').count()
        social_count = TextAnalysis.query.filter_by(user_id=user_id, text_type='social').count()
        
        return jsonify({
            'total_analyses': total,
            'safe_count': safe,
            'phishing_count': phishing,
            'by_type': {
                'email': email_count,
                'sms': sms_count,
                'social': social_count,
                'general': total - email_count - sms_count - social_count
            }
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error fetching stats: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500
