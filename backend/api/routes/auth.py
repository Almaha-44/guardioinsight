"""
Authentication Routes
Handles user registration, login, token refresh, and logout
"""
from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import (
    create_access_token,
    create_refresh_token,
    jwt_required,
    get_jwt_identity,
    get_jwt
)
from datetime import datetime, timezone
import re

from database.models import User, db

bp = Blueprint('auth', __name__)


def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None


def validate_password(password, language='en'):
    """
    Validate password strength - NIST SP 800-63B compliant
    - At least 8 characters
    - Block common passwords
    - No forced complexity (uppercase/lowercase/numbers)
    """
    if len(password) < 8:
        msg = 'كلمة المرور يجب أن تكون 8 أحرف على الأقل' if language == 'ar' else 'Password must be at least 8 characters long'
        return False, msg
    
    # Block commonly breached passwords
    common_passwords = [
        'password', '12345678', '123456789', 'qwerty123', 'admin123',
        'password1', 'iloveyou', 'sunshine1', 'princess1', 'football1',
        'guardio123', 'abcdefgh', 'qwertyui', '11111111', '00000000'
    ]
    if password.lower() in common_passwords:
        msg = 'كلمة المرور شائعة جداً. اختر كلمة مرور أقوى.' if language == 'ar' else 'This password is too common. Please choose a stronger one.'
        return False, msg
    
    return True, 'Password is valid'


@bp.route('/register', methods=['POST'])
def register():
    """
    Register a new user
    
    Request Body:
    {
        "username": "string",
        "email": "string",
        "password": "string"
    }
    """
    try:
        data = request.get_json()
        lang = data.get('language', 'en') if data else 'en'
        
        # Validate required fields
        if not data or not all(k in data for k in ('username', 'email', 'password')):
            return jsonify({
                'error': 'الحقول المطلوبة مفقودة' if lang == 'ar' else 'Missing required fields',
                'required': ['username', 'email', 'password']
            }), 400
        
        username = data['username'].strip()
        email = data['email'].strip().lower()
        password = data['password']
        
        # Validate username
        if len(username) < 3 or len(username) > 50:
            return jsonify({
                'error': 'اسم المستخدم يجب أن يكون بين 3 و 50 حرفاً' if lang == 'ar' else 'Username must be between 3 and 50 characters'
            }), 400
        
        # Validate email
        if not validate_email(email):
            return jsonify({'error': 'صيغة البريد الإلكتروني غير صحيحة' if lang == 'ar' else 'Invalid email format'}), 400
        
        # Validate password
        is_valid, message = validate_password(password, lang)
        if not is_valid:
            return jsonify({'error': message}), 400
        
        # Check if user already exists
        if User.query.filter_by(username=username).first():
            return jsonify({'error': 'اسم المستخدم مسجل مسبقاً' if lang == 'ar' else 'Username already exists'}), 409
        
        if User.query.filter_by(email=email).first():
            return jsonify({'error': 'البريد الإلكتروني مسجل مسبقاً' if lang == 'ar' else 'Email already registered'}), 409
        
        # Create new user
        user = User(
            username=username,
            email=email,
            role='user'
        )
        user.set_password(password)
        
        db.session.add(user)
        db.session.commit()
        
        # Auto-login: return JWT tokens immediately (SPA best practice)
        access_token = create_access_token(identity=user.user_id)
        refresh_token = create_refresh_token(identity=user.user_id)
        
        return jsonify({
            'message': 'تم إنشاء الحساب بنجاح' if lang == 'ar' else 'User registered successfully',
            'access_token': access_token,
            'refresh_token': refresh_token,
            'user': user.to_dict()
        }), 201
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


@bp.route('/login', methods=['POST'])
def login():
    """
    Login user and return JWT tokens
    
    Request Body:
    {
        "email": "string",
        "password": "string"
    }
    """
    try:
        data = request.get_json()
        lang = data.get('language', 'en') if data else 'en'
        
        if not data or not all(k in data for k in ('email', 'password')):
            return jsonify({
                'error': 'البريد الإلكتروني وكلمة المرور مطلوبان' if lang == 'ar' else 'Missing email or password'
            }), 400
        
        email = data['email'].strip().lower()
        password = data['password']
        
        # Find user
        user = User.query.filter_by(email=email).first()
        
        if not user or not user.check_password(password):
            return jsonify({'error': 'البريد الإلكتروني أو كلمة المرور غير صحيحة' if lang == 'ar' else 'Invalid email or password'}), 401
        
        if not user.is_active:
            return jsonify({'error': 'الحساب معطّل' if lang == 'ar' else 'Account is deactivated'}), 403
        
        # Update last login
        user.last_login = datetime.now(timezone.utc)
        db.session.commit()
        
        # Create tokens
        access_token = create_access_token(identity=user.user_id)
        refresh_token = create_refresh_token(identity=user.user_id)
        
        return jsonify({
            'message': 'تم تسجيل الدخول بنجاح' if lang == 'ar' else 'Login successful',
            'access_token': access_token,
            'refresh_token': refresh_token,
            'user': user.to_dict()
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/refresh', methods=['POST'])
@jwt_required(refresh=True)
def refresh():
    """
    Refresh access token using refresh token
    
    Headers:
        Authorization: Bearer <refresh_token>
    """
    try:
        current_user_id = get_jwt_identity()
        
        # Verify user still exists and is active
        user = User.query.get(current_user_id)
        if not user or not user.is_active:
            return jsonify({'error': 'User not found or inactive'}), 401
        
        # Create new access token
        access_token = create_access_token(identity=current_user_id)
        
        return jsonify({
            'access_token': access_token
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/me', methods=['GET'])
@jwt_required()
def get_current_user():
    """
    Get current user information
    
    Headers:
        Authorization: Bearer <access_token>
    """
    try:
        current_user_id = get_jwt_identity()
        user = User.query.get(current_user_id)
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        return jsonify({
            'user': user.to_dict()
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/logout', methods=['POST'])
@jwt_required()
def logout():
    """
    Logout user — blacklists the JWT token in Redis
    
    Headers:
        Authorization: Bearer <access_token>
    """
    try:
        # Blacklist the token in Redis so it cannot be reused
        jti = get_jwt()['jti']
        exp = get_jwt()['exp']
        
        # Calculate remaining TTL for the token
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).timestamp()
        ttl = max(int(exp - now), 1)
        
        # Store in Redis with auto-expiry matching token lifetime
        try:
            current_app.redis.setex(f'blacklist:{jti}', ttl, 'revoked')
        except Exception as redis_err:
            current_app.logger.warning(f"Could not blacklist token in Redis: {redis_err}")
        
        return jsonify({
            'message': 'Logout successful'
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/change-password', methods=['POST'])
@jwt_required()
def change_password():
    """
    Change user password
    
    Request Body:
    {
        "old_password": "string",
        "new_password": "string"
    }
    """
    try:
        current_user_id = get_jwt_identity()
        data = request.get_json()
        
        if not data or not all(k in data for k in ('old_password', 'new_password')):
            return jsonify({
                'error': 'Missing old_password or new_password'
            }), 400
        
        user = User.query.get(current_user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Verify old password
        if not user.check_password(data['old_password']):
            return jsonify({'error': 'Invalid old password'}), 401
        
        # Validate new password
        is_valid, message = validate_password(data['new_password'])
        if not is_valid:
            return jsonify({'error': message}), 400
        
        # Update password
        user.set_password(data['new_password'])
        db.session.commit()
        
        return jsonify({
            'message': 'Password changed successfully'
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500
