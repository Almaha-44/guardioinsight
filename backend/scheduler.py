"""
Scheduler Module - Guardio Insight
Handles automatic model retraining and periodic tasks
"""
import logging
import os
from datetime import datetime, timezone
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
import pandas as pd

logger = logging.getLogger(__name__)


class RetrainingScheduler:
    """
    Manages automatic model retraining
    Runs periodic retraining based on user reports
    """
    
    def __init__(self, app=None):
        """Initialize scheduler"""
        self.scheduler = BackgroundScheduler()
        self.app = app
        self.is_running = False
        
    def init_app(self, app):
        """Initialize with Flask app"""
        self.app = app
        
        if app.config.get('RETRAINING_ENABLED', True):
            interval_days = app.config.get('RETRAINING_INTERVAL_DAYS', 7)
            
            # Schedule retraining job
            self.scheduler.add_job(
                func=self.run_retraining_job,
                trigger=IntervalTrigger(days=interval_days),
                id='model_retraining',
                name='Automatic Model Retraining',
                replace_existing=True
            )
            
            logger.info(f"Retraining scheduler configured: every {interval_days} days")
    
    def start(self):
        """Start the scheduler"""
        if not self.is_running:
            self.scheduler.start()
            self.is_running = True
            logger.info("Retraining scheduler started")
    
    def shutdown(self):
        """Shutdown the scheduler"""
        if self.is_running:
            self.scheduler.shutdown()
            self.is_running = False
            logger.info("Retraining scheduler stopped")
    
    def run_retraining_job(self):
        """
        Execute retraining job with security validation
        Exports user reports and retrains models
        Protected against data poisoning attacks
        """
        try:
            logger.info("Starting automatic retraining job with security checks...")
            
            with self.app.app_context():
                from database.models import db, UserReport
                from security_validation import get_validator
                
                # Get minimum reports threshold
                min_reports = self.app.config.get('RETRAINING_MIN_REPORTS', 10)
                
                # Query approved user reports (only approved ones are used for retraining)
                reports = UserReport.query.filter_by(
                    status='approved', content_type='url'
                ).all()
                
                if len(reports) < min_reports:
                    logger.info(f"Not enough reports for retraining: {len(reports)}/{min_reports}")
                    return
                
                logger.info(f"Found {len(reports)} user reports for retraining")
                
                # 🛡️ SECURITY VALIDATION
                validator = get_validator()
                is_valid, clean_reports, message = validator.validate_reports(reports)
                
                if not is_valid:
                    logger.error(f"Security validation failed: {message}")
                    # Log security alert
                    from database.models import SystemLog
                    log = SystemLog(
                        log_level='WARNING',
                        module='scheduler',
                        message=f'Data poisoning attempt detected: {message}',
                        log_metadata={
                            'reports_count': len(reports),
                            'timestamp': datetime.now(timezone.utc).isoformat()
                        }
                    )
                    db.session.add(log)
                    db.session.commit()
                    return
                
                logger.info(f"Security validation passed: {len(clean_reports)} clean reports")
                
                # Export clean reports to CSV
                df = pd.DataFrame(clean_reports)
                
                if len(df) < min_reports:
                    logger.info(f"Not enough clean reports: {len(df)}/{min_reports}")
                    return
                
                # Save to CSV (with header so retrain_url_xgboost.py can parse columns)
                backend_dir = os.path.dirname(os.path.abspath(__file__))
                reports_csv = os.path.join(backend_dir, 'phishing_reports.csv')
                # Ensure 'URL' column exists for retrain_url_xgboost.py
                if 'content' in df.columns and 'URL' not in df.columns:
                    df = df.rename(columns={'content': 'URL'})
                if 'reported_label' in df.columns and 'label' not in df.columns:
                    df = df.rename(columns={'reported_label': 'label'})
                df.to_csv(reports_csv, index=False, header=True)
                logger.info(f"Exported {len(df)} reports to {reports_csv}")
                
                # Run retraining script with absolute path and correct cwd
                import subprocess
                import sys
                retrain_script = os.path.join(backend_dir, 'ml_models', 'training', 'retrain_url_xgboost.py')
                result = subprocess.run(
                    [sys.executable, retrain_script, 'reports'],
                    capture_output=True,
                    text=True,
                    timeout=300,  # 5 minutes timeout
                    cwd=backend_dir
                )
                
                if result.returncode == 0:
                    logger.info("Retraining completed successfully")
                    logger.info(result.stdout)
                    
                    # Log to system logs
                    from database.models import SystemLog
                    log = SystemLog(
                        log_level='INFO',
                        module='scheduler',
                        message='Automatic model retraining completed',
                        log_metadata={
                            'reports_count': len(df),
                            'timestamp': datetime.now(timezone.utc).isoformat()
                        }
                    )
                    db.session.add(log)
                    db.session.commit()
                else:
                    logger.error(f"Retraining failed: {result.stderr}")
                    
                    # Log error
                    from database.models import SystemLog
                    log = SystemLog(
                        log_level='ERROR',
                        module='scheduler',
                        message='Automatic model retraining failed',
                        log_metadata={
                            'error': result.stderr,
                            'timestamp': datetime.now(timezone.utc).isoformat()
                        }
                    )
                    db.session.add(log)
                    db.session.commit()
                
        except Exception as e:
            logger.error(f"Retraining job error: {e}")
            
            # Log error to database
            try:
                with self.app.app_context():
                    from database.models import db, SystemLog
                    log = SystemLog(
                        log_level='ERROR',
                        module='scheduler',
                        message=f'Retraining job exception: {str(e)}',
                        log_metadata={'timestamp': datetime.now(timezone.utc).isoformat()}
                    )
                    db.session.add(log)
                    db.session.commit()
            except:
                pass
    
    def trigger_manual_retraining(self):
        """Manually trigger retraining (for admin use)"""
        logger.info("Manual retraining triggered")
        self.run_retraining_job()
    
    def get_status(self):
        """Get scheduler status"""
        jobs = []
        for job in self.scheduler.get_jobs():
            jobs.append({
                'id': job.id,
                'name': job.name,
                'next_run': job.next_run_time.isoformat() if job.next_run_time else None
            })
        
        return {
            'is_running': self.is_running,
            'jobs': jobs
        }


# Singleton instance
_scheduler = None

def get_scheduler():
    """Get or create scheduler singleton"""
    global _scheduler
    if _scheduler is None:
        _scheduler = RetrainingScheduler()
    return _scheduler
