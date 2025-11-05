import logging
import sys
import os
import time
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_limiter.errors import RateLimitExceeded
from security.authentication import AuthenticationEnforcer
from security.authorization import AuthorizationEnforcer
from security.database import Database
from security.validation import InputValidator
from security.audit import SecurityAuditLogger

os.makedirs('logs', exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler('logs/app.log'),
        logging.StreamHandler(sys.stdout)
    ]
)

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')

banned_ips = {}
BAN_DURATION = 180

def is_banned():
    ip = get_remote_address()
    current_time = time.time()
    
    if ip in banned_ips:
        if current_time < banned_ips[ip]:
            return True
        else:
            del banned_ips[ip]
    
    return False

def ban_ip(ip, duration=BAN_DURATION):
    banned_ips[ip] = time.time() + duration
    logging.warning(f"IP banned: {ip} for {duration}s")

def cleanup_bans():
    current_time = time.time()
    expired_ips = [ip for ip, expire_time in banned_ips.items() if current_time >= expire_time]
    for ip in expired_ips:
        del banned_ips[ip]

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per hour", "50 per minute"],
    storage_uri="memory://",
    strategy="fixed-window"
)

@app.before_request
def check_ban():
    cleanup_bans()
    if is_banned():
        ip = get_remote_address()
        logging.warning(f"Banned request blocked - IP: {ip}")
        return jsonify({'error': 'Accès temporairement bloqué. Réessayez dans 3 minutes.'}), 403

@app.errorhandler(RateLimitExceeded)
def handle_rate_limit(e):
    ip_address = get_remote_address()
    
    logging.warning(f"RATE_LIMIT_EXCEEDED IP: {ip_address} Path: {request.path}")
    
    ban_ip(ip_address, duration=BAN_DURATION)
    
    flash('Trop de requêtes. Vous êtes temporairement bloqué pour 3 minutes.', 'error')
    
    if request.path in ['/login', '/register']:
        return render_template('login.html' if request.path == '/login' else 'register.html'), 429
    
    return jsonify({'error': 'Trop de requêtes. Vous êtes temporairement bloqué pour 3 minutes.'}), 429

Database.initialize()

audit_logger = SecurityAuditLogger()
auth_enforcer = AuthenticationEnforcer(audit_logger=audit_logger)
authz_enforcer = AuthorizationEnforcer(authentication_enforcer=auth_enforcer, audit_logger=audit_logger)

try:
    auth_enforcer.register_user('admin', 'Admin123!', 'admin')
    auth_enforcer.register_user('editor', 'Editor123!', 'editor')
    auth_enforcer.register_user('viewer', 'Viewer123!', 'viewer')
except Exception:
    pass


@app.route('/')
def index():
    """Page d'accueil - redirige vers login ou dashboard"""
    if auth_enforcer.is_authenticated():
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():
    """Page d'inscription"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        if 'role' in request.form:
            ip_address = get_remote_address()
            logging.warning(f"SECURITY_ALERT: Tentative de modification de rôle depuis IP {ip_address}")
            audit_logger.log_unauthorized_access(username or 'unknown', '/register', ip_address, 'role_manipulation')
            flash('Tentative de manipulation détectée. Accès refusé.', 'error')
            return render_template('register.html')
        
        if password != confirm_password:
            flash('Les mots de passe ne correspondent pas', 'error')
            return render_template('register.html')
        
        is_valid, errors = InputValidator.validate_and_sanitize_register_data(username, password)
        
        if not is_valid:
            for error in errors:
                flash(error, 'error')
            return render_template('register.html')
        
        sanitized_username = InputValidator.sanitize_html(username)
        
        if auth_enforcer.register_user(sanitized_username, password, 'viewer'):
            flash('Inscription réussie ! Vous pouvez maintenant vous connecter', 'success')
            return redirect(url_for('login'))
        else:
            flash('Ce nom d\'utilisateur existe déjà', 'error')
    
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    """Page de connexion"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        ip_address = get_remote_address()
        
        sql_injection_username, _ = InputValidator.detect_sql_injection(username)
        sql_injection_password, _ = InputValidator.detect_sql_injection(password)
        
        if sql_injection_username:
            logging.error(f"SQL_INJECTION_DETECTED IP: {ip_address} Input: {username[:50]}")
            audit_logger.log_sql_injection(username, ip_address, username)
            ban_ip(ip_address, duration=BAN_DURATION)
            flash('Tentative d\'injection détectée. Accès refusé.', 'error')
            return render_template('login.html')
        
        if sql_injection_password:
            logging.error(f"SQL_INJECTION_DETECTED IP: {ip_address} Input: {password[:50]}")
            audit_logger.log_sql_injection(username, ip_address, password)
            ban_ip(ip_address, duration=BAN_DURATION)
            flash('Tentative d\'injection détectée. Accès refusé.', 'error')
            return render_template('login.html')
        
        sanitized_username = InputValidator.sanitize_html(username)
        
        result = auth_enforcer.check_authentication(sanitized_username, password)
        
        if result['authenticated']:
            logging.info(f"LOGIN_ATTEMPT success: true IP: {ip_address} User: {result['username']}")
            flash(f"Connexion réussie ! Bienvenue {result['username']} ({result['role']})", 'success')
            return redirect(url_for('dashboard'))
        else:
            logging.warning(f"LOGIN_ATTEMPT success: false IP: {ip_address} User: {username} Reason: {result['message']}")
            
            failed_attempts = getattr(session, 'failed_login_attempts', 0) + 1
            session['failed_login_attempts'] = failed_attempts
            
            if failed_attempts >= 5:
                ban_ip(ip_address, duration=BAN_DURATION)
                session['failed_login_attempts'] = 0
                flash('Trop de tentatives échouées. Vous êtes bloqué pendant 3 minutes.', 'error')
            else:
                flash(result['message'], 'error')
    
    return render_template('login.html')


@app.route('/dashboard')
def dashboard():
    """Tableau de bord - accessible seulement aux utilisateurs connectés"""
    auth_result = auth_enforcer.check_authentication()
    
    if not auth_result['authenticated']:
        flash('Vous devez être connecté pour accéder à cette page', 'error')
        return redirect(url_for('login'))
    
    return render_template('dashboard.html', 
                         username=auth_result['username'],
                         role=auth_result['role'])


@app.route('/logout')
def logout():
    """Déconnexion"""
    auth_enforcer.logout()
    flash('Vous avez été déconnecté', 'info')
    return redirect(url_for('login'))


@app.route('/admin')
@authz_enforcer.require_permission('admin', 'admin')
def admin_page():
    """Page admin - accessible seulement aux administrateurs"""
    auth_result = auth_enforcer.check_authentication()
    return render_template('admin.html',
                         username=auth_result['username'],
                         role=auth_result['role'])


@app.route('/api/users', methods=['POST'])
@authz_enforcer.require_permission('admin', 'write')
def create_user_api():
    """API pour créer des utilisateurs - accessible seulement aux admins avec permission write"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'Données JSON requises'}), 400
    
    username = data.get('username', '').strip()
    password = data.get('password', '')
    email = data.get('email', '').strip()
    age = data.get('age')
    
    if not username or not password:
        return jsonify({'error': 'Username et password requis'}), 400
    
    is_valid, errors = InputValidator.validate_and_sanitize_register_data(username, password, email, age)
    
    if not is_valid:
        return jsonify({'error': 'Validation échouée', 'details': errors}), 400
    
    sanitized_username = InputValidator.sanitize_html(username)
    
    if auth_enforcer.register_user(sanitized_username, password, 'viewer'):
        auth_result = auth_enforcer.check_authentication()
        ip_address = get_remote_address()
        
        audit_logger.log_event(
            'USER_CREATED',
            auth_result.get('username'),
            ip_address,
            'INFO',
            {'created_user': sanitized_username}
        )
        
        return jsonify({
            'success': True,
            'message': f'Utilisateur {sanitized_username} créé avec succès',
            'username': sanitized_username
        }), 201
    else:
        return jsonify({'error': 'Ce nom d\'utilisateur existe déjà'}), 409


if __name__ == '__main__':
    host = os.getenv('FLASK_HOST', '0.0.0.0')
    port = int(os.getenv('FLASK_PORT', '5000'))
    debug = os.getenv('FLASK_DEBUG', 'False').lower() == 'true'
    
    app.run(host=host, port=port, debug=debug)
