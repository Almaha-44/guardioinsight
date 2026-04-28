"""
Pytest configuration for Guardio Insight backend tests
Shared fixtures for all test modules
"""
import sys
import os
import pytest

# Add backend directory to path
backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)


@pytest.fixture(scope='session')
def app():
    """Create Flask application for testing"""
    from app import create_app
    app = create_app('testing')
    yield app


@pytest.fixture(scope='session')
def client(app):
    """Flask test client"""
    return app.test_client()


@pytest.fixture(scope='session')
def app_context(app):
    """Application context for DB operations"""
    with app.app_context() as ctx:
        yield ctx


@pytest.fixture(scope='module')
def url_detector():
    """URL Detector instance"""
    from ml_models.url_detector import URLDetectorV2
    return URLDetectorV2()


@pytest.fixture(scope='module')
def text_analyzer():
    """Text Analyzer instance (rule-based, no BERT download)"""
    from ml_models.text_analyzer import TextAnalyzer
    analyzer = TextAnalyzer(auto_init=False)
    return analyzer


@pytest.fixture(scope='module')
def network_monitor():
    """Network Monitor instance"""
    from ml_models.network_monitor import get_network_monitor
    return get_network_monitor()
