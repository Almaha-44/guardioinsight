"""
URL Analysis Routes
Handles URL phishing detection with Redis caching
"""
import json
import hashlib
from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity
from datetime import datetime
import os

from database.models import URLAnalysis, Blacklist, User, db
from ml_models.url_detector import URLDetector

bp = Blueprint('url_analysis', __name__)

# Initialize URL Detector (lazy loading)
_url_detector = None

# Cache TTL in seconds (5 minutes)
URL_CACHE_TTL = 300


def get_url_detector():
    """Get or initialize URL Detector"""
    global _url_detector
    if _url_detector is None:
        # Use default paths from URLDetector class
        _url_detector = URLDetector()
    return _url_detector


def _get_redis():
    """Get Redis client from app config, returns None if unavailable"""
    try:
        import redis
        redis_url = os.environ.get('REDIS_URL', 'redis://localhost:6379/0')
        return redis.from_url(redis_url, decode_responses=True)
    except Exception:
        return None


def _cache_key(url: str) -> str:
    """Generate a cache key for a URL"""
    return f"url_cache:{hashlib.sha256(url.encode()).hexdigest()}"


@bp.route('/analyze', methods=['POST'])
def analyze_url():
    """
    Analyze URL for phishing
    
    Request Body:
    {
        "url": "string"
    }
    
    Optional: Include Authorization header for logged-in users
    """
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({'error': 'URL is required'}), 400
        
        url = data['url'].strip()
        language = data.get('language', 'en')
        
        if not url:
            return jsonify({'error': 'URL cannot be empty'}), 400
        
        # Get user ID if authenticated (optional)
        user_id = None
        try:
            from flask_jwt_extended import verify_jwt_in_request
            verify_jwt_in_request(optional=True)
            user_id = get_jwt_identity()
        except:
            pass
        
        # ========================================
        # Redis Cache Check (5 min TTL)
        # ========================================
        redis_client = _get_redis()
        cache_key = _cache_key(url)
        if redis_client:
            try:
                cached = redis_client.get(cache_key)
                if cached:
                    result = json.loads(cached)
                    result['source'] = result.get('source', 'cached') + '_cached'
                    current_app.logger.info(f"Cache hit for URL: {url[:50]}...")
                    return jsonify(result), 200
            except Exception as e:
                current_app.logger.debug(f"Cache read failed: {e}")
        
        # Check blacklist first — safely extract domain
        from urllib.parse import urlparse
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path.split('/')[0]  # handles URLs without scheme
        except Exception:
            domain = url
        
        blacklist_entry = Blacklist.query.filter(
            (Blacklist.content == url) | 
            (Blacklist.content.in_([domain]))  # Check domain safely
        ).first()
        
        if blacklist_entry:
            if language == 'ar':
                bl_explanation = 'هذا الرابط مدرج في القائمة السوداء لمواقع التصيد المعروفة'
                bl_recommendations = [
                    'تحذير: هذا موقع تصيد مؤكد',
                    'لا تزور هذا الموقع',
                    'لا تدخل أي معلومات',
                    'أبلغ قسم تقنية المعلومات'
                ]
            else:
                bl_explanation = 'This URL is in our blacklist of known phishing sites'
                bl_recommendations = [
                    'CRITICAL: This is a confirmed phishing site',
                    'DO NOT visit this website',
                    'DO NOT enter any information',
                    'Report this to your IT department'
                ]
            
            result = {
                'url': url,
                'prediction': 'Phishing',
                'confidence': 100.0,
                'severity': 'High',
                'explanation': bl_explanation,
                'recommendations': bl_recommendations,
                'source': 'blacklist',
                'features': {}
            }
            
            # Save to database
            analysis = URLAnalysis(
                user_id=user_id,
                url=url,
                prediction='Phishing',
                confidence=100.0,
                severity='High',
                explanation=result['explanation'],
                features={},
                source='blacklist'
            )
            db.session.add(analysis)
            db.session.commit()
            
            return jsonify(result), 200
        
        # ========================================
        # NEW: Multi-Source Verification System
        # Uses: ML Model + PhishTank + Google Safe Browsing
        # ========================================
        try:
            from services.multi_source_verifier import get_verifier
            verifier = get_verifier()
            verification = verifier.verify_url(url, language=language)
            
            # Map threat level to prediction format
            if verification.threat_level.value == "dangerous":
                prediction = "Phishing"
                severity = "High"
            elif verification.threat_level.value == "suspicious":
                prediction = "Suspicious"
                severity = "Medium"
            elif verification.threat_level.value == "safe":
                prediction = "Safe"
                severity = "Low"
            else:
                prediction = "Unknown"
                severity = "Unknown"
            
            # Build comprehensive explanation (localized)
            sources_info = []
            if verification.details.get("phishtank", {}).get("in_database"):
                sources_info.append("PhishTank: " + ("مُدرج في قاعدة البيانات" if language == 'ar' else "Found in database"))
            if verification.details.get("google_safe_browsing", {}).get("is_threat"):
                threats = verification.details["google_safe_browsing"].get("threat_types", [])
                sources_info.append(f"Google: {', '.join(threats)}")
            if verification.details.get("ml_model", {}).get("is_phishing"):
                ml_conf = verification.details["ml_model"].get("confidence", 0)
                if language == 'ar':
                    sources_info.append(f"نموذج الذكاء الاصطناعي: نسبة الثقة {ml_conf:.1f}%")
                else:
                    sources_info.append(f"ML Model: {ml_conf:.1f}% confidence")
            
            if not sources_info:
                sources_info = ["لم يتم اكتشاف تهديدات" if language == 'ar' else "No threats detected by any source"]
            
            if language == 'ar':
                explanation = f"تم فحص {verification.sources_checked} مصادر. " + " | ".join(sources_info)
            else:
                explanation = f"Checked {verification.sources_checked} sources. " + " | ".join(sources_info)
            
            result = {
                'url': url,
                'prediction': prediction,
                'confidence': verification.confidence,
                'severity': severity,
                'explanation': explanation,
                'recommendations': verification.recommendations,
                'source': 'multi_source',
                'sources_checked': verification.sources_checked,
                'sources_flagged': verification.sources_flagged,
                'threat_level': verification.threat_level.value,
                'verification_details': verification.details,
                'features': verification.details.get("ml_model", {}).get("extracted_features", {})
            }
            
        except ImportError:
            # Fallback to old ML-only detection if services not available
            current_app.logger.warning("Multi-source verifier not available, using ML only")
            detector = get_url_detector()
            prediction_result, confidence, features = detector.predict(url)
            severity = detector.get_severity(confidence, prediction_result)
            explanation = detector.explain_prediction(features, prediction_result, language)
            recommendations = detector.get_recommendations(prediction_result, severity, language)
            
            result = {
                'url': url,
                'prediction': prediction_result,
                'confidence': confidence,
                'severity': severity,
                'explanation': explanation,
                'recommendations': recommendations,
                'source': 'ml_only',
                'features': features
            }
            prediction = prediction_result
        
        # Save to database
        analysis = URLAnalysis(
            user_id=user_id,
            url=url,
            prediction=prediction,
            confidence=result['confidence'],
            severity=result['severity'],
            explanation=result['explanation'],
            features=result.get('features', {}),
            source=result['source']
        )
        db.session.add(analysis)
        db.session.commit()
        
        result['analysis_id'] = analysis.analysis_id
        
        # ========================================
        # Cache the result in Redis (5 min TTL)
        # ========================================
        if redis_client:
            try:
                # Store without analysis_id (DB-specific)
                cache_data = {k: v for k, v in result.items() if k != 'analysis_id'}
                redis_client.setex(cache_key, URL_CACHE_TTL, json.dumps(cache_data, default=str))
            except Exception as e:
                current_app.logger.debug(f"Cache write failed: {e}")
        
        return jsonify(result), 200
        
    except Exception as e:
        current_app.logger.error(f"Error analyzing URL: {str(e)}")
        import traceback
        current_app.logger.error(traceback.format_exc())
        return jsonify({'error': 'Internal server error', 'details': str(e)}), 500


@bp.route('/history', methods=['GET'])
@jwt_required()
def get_history():
    """
    Get user's URL analysis history
    
    Query Parameters:
        - limit: Number of results (default: 50)
        - offset: Pagination offset (default: 0)
    """
    try:
        user_id = get_jwt_identity()
        
        limit = request.args.get('limit', 50, type=int)
        offset = request.args.get('offset', 0, type=int)
        
        # Limit max results
        limit = min(limit, 100)
        
        analyses = URLAnalysis.query.filter_by(user_id=user_id)\
            .order_by(URLAnalysis.created_at.desc())\
            .limit(limit)\
            .offset(offset)\
            .all()
        
        total = URLAnalysis.query.filter_by(user_id=user_id).count()
        
        return jsonify({
            'analyses': [analysis.to_dict() for analysis in analyses],
            'total': total,
            'limit': limit,
            'offset': offset
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error fetching history: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/history/<int:analysis_id>', methods=['GET'])
@jwt_required()
def get_analysis_detail(analysis_id):
    """
    Get specific analysis details
    
    Path Parameters:
        - analysis_id: Analysis ID
    """
    try:
        user_id = get_jwt_identity()
        
        analysis = URLAnalysis.query.filter_by(
            analysis_id=analysis_id,
            user_id=user_id
        ).first()
        
        if not analysis:
            return jsonify({'error': 'Analysis not found'}), 404
        
        return jsonify(analysis.to_dict()), 200
        
    except Exception as e:
        current_app.logger.error(f"Error fetching analysis: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/report', methods=['POST'])
def report_url():
    """
    Report URL as safe or phishing (user feedback)
    
    Request Body:
    {
        "url": "string",
        "label": "safe" | "phishing",
        "original_prediction": "string" (optional)
    }
    """
    try:
        data = request.get_json()
        
        if not data or not all(k in data for k in ('url', 'label')):
            return jsonify({'error': 'URL and label are required'}), 400
        
        url = data['url'].strip()
        label = data['label'].lower()
        
        if label not in ['safe', 'phishing']:
            return jsonify({'error': 'Label must be "safe" or "phishing"'}), 400
        
        # Get user ID if authenticated (optional)
        user_id = None
        try:
            from flask_jwt_extended import verify_jwt_in_request
            verify_jwt_in_request(optional=True)
            user_id = get_jwt_identity()
        except:
            pass
        
        # Save report to database
        from database.models import UserReport
        report = UserReport(
            user_id=user_id,
            content=url,
            content_type='url',
            reported_label=label,
            original_prediction=data.get('original_prediction')
        )
        db.session.add(report)
        db.session.commit()
        
        return jsonify({
            'message': f'URL reported as {label}. Thank you for your feedback!',
            'report_id': report.report_id
        }), 201
        
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error reporting URL: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/stats', methods=['GET'])
@jwt_required()
def get_stats():
    """
    Get user's analysis statistics
    """
    try:
        user_id = get_jwt_identity()
        
        total = URLAnalysis.query.filter_by(user_id=user_id).count()
        safe = URLAnalysis.query.filter_by(user_id=user_id, prediction='Safe').count()
        phishing = URLAnalysis.query.filter_by(user_id=user_id, prediction='Phishing').count()
        
        # Get recent analyses
        recent = URLAnalysis.query.filter_by(user_id=user_id)\
            .order_by(URLAnalysis.created_at.desc())\
            .limit(5)\
            .all()
        
        return jsonify({
            'total_analyses': total,
            'safe_count': safe,
            'phishing_count': phishing,
            'recent_analyses': [analysis.to_dict() for analysis in recent]
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error fetching stats: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500
