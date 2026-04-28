"""
Admin Routes - Guardio Insight
Complete Admin Panel API Implementation
"""
from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity
from datetime import datetime, timedelta, timezone
from functools import wraps
import os

from database.models import (
    User, URLAnalysis, TextAnalysis, NetworkAlert, 
    UserReport, Blacklist, SystemLog, db
)

bp = Blueprint('admin', __name__)


def admin_required(fn):
    """Decorator to check if user is admin"""
    @wraps(fn)
    @jwt_required()
    def wrapper(*args, **kwargs):
        user_id = get_jwt_identity()
        user = User.query.get(user_id)
        if not user or user.role != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return fn(*args, **kwargs)
    return wrapper


# ============================================
# User Management
# ============================================

@bp.route('/users', methods=['GET'])
@admin_required
def get_users():
    """
    Get all users with pagination
    
    Query Parameters:
        - page: Page number (default: 1)
        - per_page: Items per page (default: 20, max: 100)
        - search: Search by username or email
        - role: Filter by role (user/admin)
        - is_active: Filter by status (true/false)
    """
    try:
        page = request.args.get('page', 1, type=int)
        per_page = min(request.args.get('per_page', 20, type=int), 100)
        search = request.args.get('search', '')
        role = request.args.get('role', '')
        is_active = request.args.get('is_active', '')
        
        query = User.query
        
        # Apply filters
        if search:
            query = query.filter(
                (User.username.ilike(f'%{search}%')) |
                (User.email.ilike(f'%{search}%'))
            )
        if role:
            query = query.filter_by(role=role)
        if is_active:
            query = query.filter_by(is_active=is_active.lower() == 'true')
        
        # Order by creation date
        query = query.order_by(User.created_at.desc())
        
        # Paginate
        paginated = query.paginate(page=page, per_page=per_page, error_out=False)
        
        return jsonify({
            'users': [user.to_dict() for user in paginated.items],
            'total': paginated.total,
            'pages': paginated.pages,
            'current_page': page,
            'per_page': per_page,
            'has_next': paginated.has_next,
            'has_prev': paginated.has_prev
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting users: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/users/<int:user_id>', methods=['GET'])
@admin_required
def get_user(user_id):
    """Get user details by ID"""
    try:
        user = User.query.get(user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Get user statistics
        url_count = URLAnalysis.query.filter_by(user_id=user_id).count()
        text_count = TextAnalysis.query.filter_by(user_id=user_id).count()
        alert_count = NetworkAlert.query.filter_by(user_id=user_id).count()
        report_count = UserReport.query.filter_by(user_id=user_id).count()
        
        user_data = user.to_dict()
        user_data['statistics'] = {
            'url_analyses': url_count,
            'text_analyses': text_count,
            'network_alerts': alert_count,
            'reports_submitted': report_count
        }
        
        return jsonify(user_data), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting user: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/users/<int:user_id>', methods=['PUT'])
@admin_required
def update_user(user_id):
    """
    Update user details
    
    Request Body:
    {
        "role": "user" | "admin",
        "is_active": true | false
    }
    """
    try:
        user = User.query.get(user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        data = request.get_json()
        
        # Update role
        if 'role' in data:
            if data['role'] not in ['user', 'admin']:
                return jsonify({'error': 'Invalid role. Must be "user" or "admin"'}), 400
            user.role = data['role']
        
        # Update active status
        if 'is_active' in data:
            user.is_active = bool(data['is_active'])
        
        db.session.commit()
        
        # Log action
        log_admin_action('update_user', f'Updated user {user.username}', {'user_id': user_id})
        
        return jsonify({
            'message': 'User updated successfully',
            'user': user.to_dict()
        }), 200
        
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error updating user: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/users/<int:user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    """Delete/deactivate user"""
    try:
        user = User.query.get(user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Don't allow deleting yourself
        current_user_id = get_jwt_identity()
        if user_id == current_user_id:
            return jsonify({'error': 'Cannot delete your own account'}), 400
        
        # Deactivate instead of hard delete (to preserve data integrity)
        user.is_active = False
        db.session.commit()
        
        # Log action
        log_admin_action('delete_user', f'Deactivated user {user.username}', {'user_id': user_id})
        
        return jsonify({
            'message': f'User {user.username} has been deactivated'
        }), 200
        
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error deleting user: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


# ============================================
# Statistics & Dashboard
# ============================================

@bp.route('/stats', methods=['GET'])
@admin_required
def get_stats():
    """Get comprehensive system statistics"""
    try:
        # User statistics
        total_users = User.query.count()
        active_users = User.query.filter_by(is_active=True).count()
        admin_users = User.query.filter_by(role='admin').count()
        
        # Today's new users
        today = datetime.now(timezone.utc).date()
        new_users_today = User.query.filter(
            db.func.date(User.created_at) == today
        ).count()
        
        # Analysis statistics
        total_url_analyses = URLAnalysis.query.count()
        total_text_analyses = TextAnalysis.query.count()
        total_network_alerts = NetworkAlert.query.count()
        
        # Phishing detection stats
        url_phishing = URLAnalysis.query.filter_by(prediction='Phishing').count()
        url_safe = URLAnalysis.query.filter_by(prediction='Safe').count()
        text_phishing = TextAnalysis.query.filter_by(prediction='Phishing').count()
        text_safe = TextAnalysis.query.filter_by(prediction='Safe').count()
        
        # Today's analyses
        url_today = URLAnalysis.query.filter(
            db.func.date(URLAnalysis.created_at) == today
        ).count()
        text_today = TextAnalysis.query.filter(
            db.func.date(TextAnalysis.created_at) == today
        ).count()
        
        # Blacklist stats
        blacklist_count = Blacklist.query.count()
        
        # User reports
        pending_reports = UserReport.query.count()
        
        return jsonify({
            'users': {
                'total': total_users,
                'active': active_users,
                'admin': admin_users,
                'new_today': new_users_today
            },
            'analyses': {
                'url': {
                    'total': total_url_analyses,
                    'phishing': url_phishing,
                    'safe': url_safe,
                    'today': url_today,
                    'detection_rate': round(url_phishing / max(total_url_analyses, 1) * 100, 2)
                },
                'text': {
                    'total': total_text_analyses,
                    'phishing': text_phishing,
                    'safe': text_safe,
                    'today': text_today,
                    'detection_rate': round(text_phishing / max(total_text_analyses, 1) * 100, 2)
                },
                'network': {
                    'total_alerts': total_network_alerts
                }
            },
            'security': {
                'blacklist_entries': blacklist_count,
                'pending_reports': pending_reports
            },
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting stats: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/stats/chart/<chart_type>', methods=['GET'])
@admin_required
def get_chart_data(chart_type):
    """
    Get chart data for dashboard
    
    Path Parameters:
        - chart_type: 'daily', 'weekly', 'monthly'
    """
    try:
        days = {'daily': 7, 'weekly': 30, 'monthly': 90}.get(chart_type, 7)
        start_date = datetime.now(timezone.utc) - timedelta(days=days)
        
        # Get URL analyses per day
        url_data = db.session.query(
            db.func.date(URLAnalysis.created_at).label('date'),
            db.func.count().label('count'),
            db.func.sum(db.case((URLAnalysis.prediction == 'Phishing', 1), else_=0)).label('phishing')
        ).filter(
            URLAnalysis.created_at >= start_date
        ).group_by(
            db.func.date(URLAnalysis.created_at)
        ).all()
        
        # Get text analyses per day
        text_data = db.session.query(
            db.func.date(TextAnalysis.created_at).label('date'),
            db.func.count().label('count'),
            db.func.sum(db.case((TextAnalysis.prediction == 'Phishing', 1), else_=0)).label('phishing')
        ).filter(
            TextAnalysis.created_at >= start_date
        ).group_by(
            db.func.date(TextAnalysis.created_at)
        ).all()
        
        return jsonify({
            'period': chart_type,
            'days': days,
            'url_analyses': [
                {'date': str(row.date), 'total': row.count, 'phishing': row.phishing or 0}
                for row in url_data
            ],
            'text_analyses': [
                {'date': str(row.date), 'total': row.count, 'phishing': row.phishing or 0}
                for row in text_data
            ]
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting chart data: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


# ============================================
# Blacklist Management
# ============================================

@bp.route('/blacklist', methods=['GET'])
@admin_required
def get_blacklist():
    """Get blacklist entries with pagination"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = min(request.args.get('per_page', 50, type=int), 100)
        content_type = request.args.get('type', '')
        
        query = Blacklist.query
        if content_type:
            query = query.filter_by(content_type=content_type)
        
        query = query.order_by(Blacklist.created_at.desc())
        paginated = query.paginate(page=page, per_page=per_page, error_out=False)
        
        return jsonify({
            'entries': [entry.to_dict() for entry in paginated.items],
            'total': paginated.total,
            'pages': paginated.pages,
            'current_page': page
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting blacklist: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/blacklist', methods=['POST'])
@admin_required
def add_to_blacklist():
    """
    Add entry to blacklist
    
    Request Body:
    {
        "content": "malicious-site.tk",
        "content_type": "domain" | "url" | "keyword",
        "reason": "Known phishing domain"
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'content' not in data:
            return jsonify({'error': 'Content is required'}), 400
        
        content = data['content'].strip().lower()
        content_type = data.get('content_type', 'domain')
        reason = data.get('reason', '')
        
        # Check if already exists
        existing = Blacklist.query.filter_by(content=content).first()
        if existing:
            return jsonify({'error': 'Entry already exists in blacklist'}), 409
        
        # Create entry
        admin_id = get_jwt_identity()
        entry = Blacklist(
            content=content,
            content_type=content_type,
            reason=reason,
            added_by=admin_id
        )
        
        db.session.add(entry)
        db.session.commit()
        
        # Log action
        log_admin_action('add_blacklist', f'Added {content} to blacklist', {'content': content})
        
        return jsonify({
            'message': 'Entry added to blacklist',
            'entry': entry.to_dict()
        }), 201
        
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error adding to blacklist: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/blacklist/<int:entry_id>', methods=['DELETE'])
@admin_required
def remove_from_blacklist(entry_id):
    """Remove entry from blacklist"""
    try:
        entry = Blacklist.query.get(entry_id)
        if not entry:
            return jsonify({'error': 'Entry not found'}), 404
        
        content = entry.content
        db.session.delete(entry)
        db.session.commit()
        
        # Log action
        log_admin_action('remove_blacklist', f'Removed {content} from blacklist', {'entry_id': entry_id})
        
        return jsonify({'message': 'Entry removed from blacklist'}), 200
        
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error removing from blacklist: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


# ============================================
# User Reports
# ============================================

@bp.route('/reports', methods=['GET'])
@admin_required
def get_reports():
    """Get user reports with pagination and optional status filter"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = min(request.args.get('per_page', 20, type=int), 100)
        status = request.args.get('status')  # pending, approved, rejected, or None=all
        
        query = UserReport.query.order_by(UserReport.created_at.desc())
        if status:
            query = query.filter_by(status=status)
        
        paginated = query.paginate(page=page, per_page=per_page, error_out=False)
        
        # Count by status for dashboard stats
        counts = {
            'pending': UserReport.query.filter_by(status='pending').count(),
            'approved': UserReport.query.filter_by(status='approved').count(),
            'rejected': UserReport.query.filter_by(status='rejected').count(),
        }
        
        return jsonify({
            'reports': [report.to_dict() for report in paginated.items],
            'total': paginated.total,
            'pages': paginated.pages,
            'current_page': page,
            'counts': counts
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting reports: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/reports/<int:report_id>/process', methods=['POST'])
@admin_required
def process_report(report_id):
    """
    Process a user report — mark as approved/rejected (NOT deleted).
    Approved reports remain available for model retraining.
    
    Request Body:
    {
        "action": "approve" | "reject",
        "add_to_blacklist": true | false
    }
    """
    try:
        from datetime import datetime
        
        report = UserReport.query.get(report_id)
        if not report:
            return jsonify({'error': 'Report not found'}), 404
        
        data = request.get_json()
        action = data.get('action', 'reject')
        add_to_blacklist = data.get('add_to_blacklist', False)
        
        if action == 'approve' and add_to_blacklist and report.reported_label == 'phishing':
            # Add to blacklist
            existing = Blacklist.query.filter_by(content=report.content).first()
            if not existing:
                entry = Blacklist(
                    content=report.content,
                    content_type=report.content_type,
                    reason=f'User reported phishing (Report #{report_id})',
                    added_by=get_jwt_identity()
                )
                db.session.add(entry)
        
        # Update status instead of deleting — approved reports are used for retraining
        report.status = 'approved' if action == 'approve' else 'rejected'
        report.processed_at = datetime.now(timezone.utc)
        report.processed_by = get_jwt_identity()
        db.session.commit()
        
        return jsonify({
            'message': f'Report processed ({action})',
            'added_to_blacklist': add_to_blacklist and action == 'approve',
            'status': report.status
        }), 200
        
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error processing report: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/reports/export', methods=['GET'])
@admin_required
def export_approved_reports():
    """
    Export approved reports as CSV for retraining.
    Returns count and path of exported file.
    """
    try:
        import pandas as pd
        
        approved = UserReport.query.filter_by(
            status='approved', content_type='url'
        ).all()
        
        if not approved:
            return jsonify({'error': 'No approved reports to export', 'count': 0}), 404
        
        rows = []
        for r in approved:
            rows.append({
                'URL': r.content,
                'label': r.reported_label,
                'original_prediction': r.original_prediction or '',
                'report_id': r.report_id,
            })
        
        df = pd.DataFrame(rows)
        backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        csv_path = os.path.join(backend_dir, 'phishing_reports.csv')
        df.to_csv(csv_path, index=False, header=True)
        
        return jsonify({
            'message': f'Exported {len(rows)} approved reports',
            'count': len(rows),
            'path': csv_path
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error exporting reports: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


# ============================================
# System Logs
# ============================================

@bp.route('/logs', methods=['GET'])
@admin_required
def get_logs():
    """
    Get system logs with filtering
    
    Query Parameters:
        - page: Page number
        - per_page: Items per page
        - level: Filter by log level (INFO, WARNING, ERROR)
        - module: Filter by module name
    """
    try:
        page = request.args.get('page', 1, type=int)
        per_page = min(request.args.get('per_page', 50, type=int), 200)
        level = request.args.get('level', '')
        module = request.args.get('module', '')
        
        query = SystemLog.query
        
        if level:
            query = query.filter_by(log_level=level.upper())
        if module:
            query = query.filter_by(module=module)
        
        query = query.order_by(SystemLog.created_at.desc())
        paginated = query.paginate(page=page, per_page=per_page, error_out=False)
        
        return jsonify({
            'logs': [log.to_dict() for log in paginated.items],
            'total': paginated.total,
            'pages': paginated.pages,
            'current_page': page
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting logs: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


# ============================================
# Model Retraining (supports: reports, dataset, incremental)
# ============================================

@bp.route('/retrain', methods=['POST'])
@admin_required
def trigger_retrain():
    """
    Trigger AI model retraining.
    
    Request Body:
        - mode: 'reports' | 'dataset' | 'incremental' (default: 'reports')
        - language: 'ar' | 'en' (default: 'en')
    """
    try:
        data = request.get_json(silent=True) or {}
        mode = data.get('mode', 'reports')
        language = data.get('language', 'en')
        
        if mode not in ('reports', 'dataset', 'incremental'):
            if language == 'ar':
                return jsonify({'error': f'وضع غير صالح: {mode}. استخدم reports أو dataset أو incremental'}), 400
            return jsonify({'error': f'Invalid mode: {mode}. Use reports/dataset/incremental'}), 400
        
        import subprocess
        import sys
        
        # If mode is reports or incremental, check for approved reports first
        if mode in ('reports', 'incremental'):
            approved = UserReport.query.filter_by(
                status='approved', content_type='url'
            ).all()
            
            if not approved:
                # Return clear bilingual error instead of letting the script fail
                pending_count = UserReport.query.filter_by(status='pending').count()
                if language == 'ar':
                    if pending_count > 0:
                        error_msg = (
                            f'لا توجد تقارير معتمدة لإعادة التدريب. '
                            f'يوجد {pending_count} تقرير معلق بانتظار موافقتك. '
                            f'قم بمراجعة التقارير والموافقة عليها أولاً، أو استخدم وضع "البيانات الكاملة" (dataset).'
                        )
                    else:
                        error_msg = (
                            'لا توجد تقارير من المستخدمين بعد. '
                            'يجب أن يقوم المستخدمون بالإبلاغ عن روابط أولاً ثم تقوم أنت بالموافقة عليها. '
                            'أو استخدم وضع "البيانات الكاملة" (dataset) للتدريب من البيانات الأصلية.'
                        )
                else:
                    if pending_count > 0:
                        error_msg = (
                            f'No approved reports available for retraining. '
                            f'There are {pending_count} pending reports awaiting your review. '
                            f'Please review and approve reports first, or use "Full Dataset" mode instead.'
                        )
                    else:
                        error_msg = (
                            'No user reports submitted yet. '
                            'Users must report URLs first, then you approve them for retraining. '
                            'Or use "Full Dataset" mode to retrain from the original dataset.'
                        )
                return jsonify({'error': error_msg, 'no_reports': True, 'pending_count': pending_count}), 400
            
            # Export approved reports to CSV
            import pandas as pd_export
            rows = [{'URL': r.content, 'label': r.reported_label} for r in approved]
            df_export = pd_export.DataFrame(rows)
            backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            csv_path = os.path.join(backend_dir, 'ml_models', 'training', 'phishing_reports.csv')
            df_export.to_csv(csv_path, index=False, header=True)
        
        # retrain_url_xgboost.py is in backend/ml_models/training/
        backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        retrain_script = os.path.join(backend_dir, 'ml_models', 'training', 'retrain_url_xgboost.py')
        
        if not os.path.exists(retrain_script):
            error_msg = 'لم يتم العثور على سكربت التدريب' if language == 'ar' else f'Retrain script not found at {retrain_script}'
            return jsonify({'error': error_msg}), 404
        
        result = subprocess.run(
            [sys.executable, retrain_script, mode],
            capture_output=True,
            text=True,
            timeout=600,  # 10 min for reports mode (feature extraction)
            cwd=os.path.dirname(retrain_script)
        )
        
        log_admin_action('retrain', f'Model retraining triggered (mode: {mode})', {
            'mode': mode,
            'success': result.returncode == 0,
            'output': result.stdout[-500:] if result.stdout else ''
        })
        
        if result.returncode == 0:
            success_msg = 'تم إعادة تدريب النموذج بنجاح' if language == 'ar' else 'Model retraining completed successfully'
            return jsonify({
                'message': success_msg,
                'mode': mode,
                'output': result.stdout
            }), 200
        else:
            error_detail = result.stderr or result.stdout
            if language == 'ar':
                error_msg = f'فشل التدريب (وضع: {mode}). التفاصيل: {error_detail[:300] if error_detail else "خطأ غير معروف"}'
            else:
                error_msg = f'Retraining failed (mode: {mode}). Details: {error_detail[:300] if error_detail else "Unknown error"}'
            return jsonify({
                'error': error_msg,
                'details': error_detail
            }), 500
            
    except subprocess.TimeoutExpired:
        error_msg = 'انتهت مهلة التدريب (10 دقائق). حاول مرة أخرى.' if language == 'ar' else 'Retraining timed out (10 minutes). Try again.'
        return jsonify({'error': error_msg}), 504
    except Exception as e:
        current_app.logger.error(f"Error triggering retrain: {str(e)}")
        return jsonify({'error': str(e)}), 500



# ============================================
# Model Registry (versions, rollback)
# ============================================

@bp.route('/model/versions', methods=['GET'])
@admin_required
def get_model_versions():
    """Get all model versions with performance metadata."""
    try:
        from ml_models.model_registry import get_registry
        registry = get_registry()
        versions = registry.get_all_versions()
        active = registry.get_active_version()
        
        return jsonify({
            'versions': versions,
            'active_version': active.get('version') if active else None,
            'total': len(versions),
        }), 200
    except Exception as e:
        current_app.logger.error(f"Error getting model versions: {str(e)}")
        return jsonify({'error': str(e)}), 500


@bp.route('/model/rollback', methods=['POST'])
@admin_required
def rollback_model():
    """
    Rollback to a specific model version.
    
    Request Body:
        - version: version ID (e.g., "v20260216_031803")
    """
    try:
        from ml_models.model_registry import get_registry
        data = request.get_json()
        version_id = data.get('version')
        
        if not version_id:
            return jsonify({'error': 'version is required'}), 400
        
        registry = get_registry()
        result = registry.rollback(version_id)
        
        if 'error' in result:
            return jsonify(result), 404
        
        log_admin_action('rollback', f'Model rolled back to {version_id}', result)
        
        return jsonify(result), 200
    except Exception as e:
        current_app.logger.error(f"Error rolling back model: {str(e)}")
        return jsonify({'error': str(e)}), 500


# ============================================
# Data Drift Monitoring
# ============================================

@bp.route('/model/drift', methods=['GET'])
@admin_required
def get_drift_report():
    """Get latest data drift analysis report."""
    try:
        from ml_models.drift_monitor import get_drift_monitor
        monitor = get_drift_monitor()
        report = monitor.get_latest_report()
        all_reports = monitor.get_all_reports()
        
        return jsonify({
            'latest': report,
            'history': all_reports[-10:],  # last 10 reports
            'total_reports': len(all_reports),
        }), 200
    except Exception as e:
        current_app.logger.error(f"Error getting drift report: {str(e)}")
        return jsonify({'error': str(e)}), 500


# ============================================
# Helper Functions
# ============================================

def log_admin_action(action: str, message: str, metadata: dict = None):
    """Log admin actions to system logs"""
    try:
        admin_id = get_jwt_identity()
        log_entry = SystemLog(
            log_level='INFO',
            module='admin',
            message=f'[Admin #{admin_id}] {action}: {message}',
            log_metadata=metadata or {}
        )
        db.session.add(log_entry)
        db.session.commit()
    except Exception as e:
        current_app.logger.error(f"Error logging admin action: {str(e)}")

