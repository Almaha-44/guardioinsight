"""
Network Monitoring Routes - Guardio Insight
Handles network traffic analysis and anomaly detection
"""
from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity
from datetime import datetime, timezone

from database.models import NetworkAlert, db
from ml_models.network_monitor import get_network_monitor

bp = Blueprint('network', __name__)


@bp.route('/status', methods=['GET'])
@jwt_required()
def get_status():
    """
    Get network monitor status
    
    Returns:
        Monitor status information
    """
    try:
        monitor = get_network_monitor()
        status = monitor.get_status()
        
        return jsonify({
            'status': 'active',
            'monitor': status,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting status: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/interfaces', methods=['GET'])
@jwt_required()
def get_interfaces():
    """
    Get available network interfaces
    
    Returns:
        List of network interfaces
    """
    try:
        monitor = get_network_monitor()
        interfaces = monitor.get_network_interfaces()
        
        return jsonify({
            'interfaces': interfaces,
            'count': len(interfaces)
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting interfaces: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/stats', methods=['GET'])
@jwt_required()
def get_network_stats():
    """
    Get current network statistics
    
    Returns:
        Network statistics
    """
    try:
        monitor = get_network_monitor()
        stats = monitor.get_network_stats()
        
        return jsonify({
            'stats': stats,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting stats: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/live-stats', methods=['GET'])
@jwt_required()
def get_live_network_stats():
    """
    Get live network statistics with real-time speed calculation.
    
    Returns:
        Live network statistics including upload/download speed in bytes/sec
    """
    try:
        monitor = get_network_monitor()
        live_stats = monitor.get_live_network_stats()
        
        return jsonify({
            'live_stats': live_stats,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting live stats: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/connections', methods=['GET'])
@jwt_required()
def get_connections():
    """
    Get active network connections
    
    Query Parameters:
        - limit: Maximum number of connections (default: 50)
        - analyze: Whether to analyze connections (default: false)
    
    Returns:
        List of active connections
    """
    try:
        limit = request.args.get('limit', 50, type=int)
        analyze = request.args.get('analyze', 'false').lower() == 'true'
        
        limit = min(limit, 200)
        
        monitor = get_network_monitor()
        connections = monitor.get_active_connections()[:limit]
        
        result = {
            'connections': connections,
            'total': len(connections),
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
        
        if analyze:
            analyzed = []
            suspicious_count = 0
            
            for conn in connections:
                analysis = monitor.analyze_connection(conn)
                analyzed.append(analysis)
                if analysis['is_suspicious']:
                    suspicious_count += 1
            
            result['analyzed_connections'] = analyzed
            result['suspicious_count'] = suspicious_count
        
        return jsonify(result), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting connections: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/start', methods=['POST'])
@jwt_required()
def start_monitoring():
    """
    Start network monitoring with real packet capture (Scapy)
    """
    try:
        monitor = get_network_monitor()
        monitor.is_monitoring = True
        monitor.start_time = datetime.now(timezone.utc)
        # Start real Scapy packet capture
        monitor.start_packet_capture()
        
        return jsonify({
            'message': 'Monitoring started with packet capture',
            'status': 'active',
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error starting monitoring: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/stop', methods=['POST'])
@jwt_required()
def stop_monitoring():
    """
    Stop network monitoring and packet capture
    """
    try:
        monitor = get_network_monitor()
        monitor.is_monitoring = False
        # Stop Scapy packet capture
        monitor.stop_packet_capture()
        
        return jsonify({
            'message': 'Monitoring stopped',
            'status': 'inactive',
            'timestamp': datetime.now(timezone.utc).isoformat()
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error stopping monitoring: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/scan', methods=['POST'])
@jwt_required()
def run_security_scan():
    """
    Run a comprehensive network security scan
    
    Returns:
        Scan results with analysis and recommendations
    """
    try:
        user_id = get_jwt_identity()
        
        # Read language from request body for localized recommendations
        data = request.get_json(silent=True) or {}
        language = data.get('language', 'en')
        
        monitor = get_network_monitor()
        results = monitor.run_security_scan(language=language)
        
        # Save alerts to database
        if results.get('alerts_generated', 0) > 0:
            recent_alerts = monitor.get_alerts(limit=results['alerts_generated'])
            for alert in recent_alerts:
                try:
                    # Sanitize numpy types before saving to DB
                    safe_data = NetworkAlert._sanitize_for_json(alert.get('data', {}))
                    
                    db_alert = NetworkAlert(
                        user_id=user_id,
                        alert_type=str(alert.get('alert_type', 'Unknown')),
                        severity=str(alert.get('severity', 'Low')),
                        description=str(alert.get('description', '')),
                        network_data=safe_data
                    )
                    db.session.add(db_alert)
                except Exception as db_error:
                    current_app.logger.error(f"DB error saving alert: {db_error}")
            
            try:
                db.session.commit()
            except Exception as commit_error:
                current_app.logger.error(f"DB commit error: {commit_error}")
                db.session.rollback()
        
        # Sanitize entire response to convert numpy types before jsonify
        clean_results = NetworkAlert._sanitize_for_json(results)
        return jsonify(clean_results), 200
        
    except Exception as e:
        current_app.logger.error(f"Error running scan: {str(e)}")
        import traceback
        current_app.logger.error(traceback.format_exc())
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/analyze', methods=['POST'])
@jwt_required()
def analyze_traffic():
    """
    Analyze current network traffic patterns
    
    Returns:
        Traffic analysis results
    """
    try:
        monitor = get_network_monitor()
        
        # Get current stats
        stats = monitor.get_network_stats()
        
        # Analyze traffic patterns
        analysis = monitor.analyze_traffic_pattern(stats)
        
        # Detect port scanning
        connections = monitor.get_active_connections()
        port_scan = monitor.detect_port_scan(connections)
        
        result = {
            'traffic_analysis': analysis,
            'port_scan_detection': port_scan,
            'connection_count': len(connections),
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
        
        # Calculate overall risk
        risk_level = 'Low'
        if analysis['is_anomalous'] or port_scan['scan_detected']:
            risk_level = 'High' if port_scan['scan_detected'] else 'Medium'
        
        result['overall_risk'] = risk_level
        
        # Sanitize numpy types before jsonify
        clean_result = NetworkAlert._sanitize_for_json(result)
        return jsonify(clean_result), 200
        
    except Exception as e:
        current_app.logger.error(f"Error analyzing traffic: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/alerts', methods=['GET'])
@jwt_required()
def get_alerts():
    """
    Get network alerts with localized explanations and recommendations
    
    Query Parameters:
        - limit: Maximum number of alerts (default: 50)
        - unresolved: Only show unresolved alerts (default: false)
        - language: 'en' or 'ar' for localized content (default: 'en')
    
    Returns:
        List of network alerts enriched with explanation and recommendations
    """
    try:
        user_id = get_jwt_identity()
        
        limit = request.args.get('limit', 50, type=int)
        unresolved = request.args.get('unresolved', 'false').lower() == 'true'
        language = request.args.get('language', 'en')
        
        limit = min(limit, 100)
        
        # Get from database
        query = NetworkAlert.query.filter_by(user_id=user_id)
        
        if unresolved:
            query = query.filter_by(resolved=False)
        
        alerts = query.order_by(NetworkAlert.created_at.desc())\
            .limit(limit)\
            .all()
        
        # Also get in-memory alerts
        monitor = get_network_monitor()
        memory_alerts = monitor.get_alerts(limit=limit, unresolved_only=unresolved)
        
        # Sanitize in-memory alerts (may contain numpy types from K-Means)
        clean_memory_alerts = NetworkAlert._sanitize_for_json(memory_alerts)
        
        # Enrich alerts with localized explanation + recommendations
        def enrich_alert(alert_dict):
            """Add translated explanation and recommendations to each alert."""
            a_type = alert_dict.get('alert_type', '')
            severity = alert_dict.get('severity', 'Low')
            data = alert_dict.get('data') or alert_dict.get('network_data') or {}
            
            alert_dict['explanation'] = monitor.get_alert_explanation(
                a_type, severity, data, language
            )
            alert_dict['recommendations'] = monitor.get_alert_recommendations(
                a_type, severity, language
            )
            return alert_dict
        
        db_alerts = [enrich_alert(alert.to_dict()) for alert in alerts]
        session_alerts = [enrich_alert(a) for a in clean_memory_alerts]
        
        return jsonify({
            'database_alerts': db_alerts,
            'session_alerts': session_alerts,
            'total_db': len(alerts),
            'total_session': len(memory_alerts)
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting alerts: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/alerts/<int:alert_id>/resolve', methods=['POST'])
@jwt_required()
def resolve_alert(alert_id):
    """
    Mark an alert as resolved
    
    Path Parameters:
        - alert_id: Alert ID
    
    Returns:
        Success message
    """
    try:
        user_id = get_jwt_identity()
        
        # Try database first
        alert = NetworkAlert.query.filter_by(
            alert_id=alert_id,
            user_id=user_id
        ).first()
        
        if alert:
            alert.resolved = True
            alert.resolved_at = datetime.now(timezone.utc)
            db.session.commit()
            return jsonify({'message': 'Alert resolved', 'alert_id': alert_id}), 200
        
        # Try in-memory
        monitor = get_network_monitor()
        if monitor.resolve_alert(alert_id):
            return jsonify({'message': 'Alert resolved', 'alert_id': alert_id}), 200
        
        return jsonify({'error': 'Alert not found'}), 404
        
    except Exception as e:
        current_app.logger.error(f"Error resolving alert: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/history', methods=['GET'])
@jwt_required()
def get_history():
    """
    Get network monitoring history
    
    Query Parameters:
        - limit: Maximum number of records (default: 50)
        - offset: Pagination offset (default: 0)
    
    Returns:
        Network monitoring history
    """
    try:
        user_id = get_jwt_identity()
        
        limit = request.args.get('limit', 50, type=int)
        offset = request.args.get('offset', 0, type=int)
        
        limit = min(limit, 100)
        
        alerts = NetworkAlert.query.filter_by(user_id=user_id)\
            .order_by(NetworkAlert.created_at.desc())\
            .limit(limit)\
            .offset(offset)\
            .all()
        
        total = NetworkAlert.query.filter_by(user_id=user_id).count()
        
        return jsonify({
            'alerts': [alert.to_dict() for alert in alerts],
            'total': total,
            'limit': limit,
            'offset': offset
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting history: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/kmeans/baseline', methods=['POST'])
@jwt_required()
def establish_kmeans_baseline():
    """
    Establish K-Means baseline for anomaly detection
    
    Request Body (optional):
        - force_retrain: Force retraining even if baseline exists (default: false)
    
    Returns:
        Baseline establishment status
    """
    try:
        data = request.get_json() or {}
        force_retrain = data.get('force_retrain', False)
        
        monitor = get_network_monitor()
        result = monitor.establish_baseline(force_retrain=force_retrain)
        
        return jsonify(result), 200
        
    except Exception as e:
        current_app.logger.error(f"Error establishing baseline: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@bp.route('/kmeans/status', methods=['GET'])
@jwt_required()
def get_kmeans_status():
    """
    Get K-Means model status
    
    Returns:
        K-Means status information
    """
    try:
        monitor = get_network_monitor()
        
        return jsonify({
            'baseline_established': monitor.baseline_established,
            'clusters': monitor.kmeans_clusters if monitor.kmeans else 0,
            'baseline_samples': len(monitor.baseline_data),
            'model_loaded': monitor.kmeans is not None
        }), 200
        
    except Exception as e:
        current_app.logger.error(f"Error getting K-Means status: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


