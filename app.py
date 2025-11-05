# Application Flask principale pour le TP Design Patterns en Sécurité Applicative

from flask import Flask, render_template, request, redirect, url_for, flash, session
from security.authentication import AuthenticationEnforcer
from security.authorization import AuthorizationEnforcer
from security.database import Database
from security.validation import InputValidator
from security.audit import SecurityAuditLogger

app = Flask(__name__)
app.secret_key = 'dev-secret-key-change-in-production'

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
def register():
    """Page d'inscription"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        role = request.form.get('role', 'viewer')
        
        if password != confirm_password:
            flash('Les mots de passe ne correspondent pas', 'error')
            return render_template('register.html')
        
        is_valid, errors = InputValidator.validate_and_sanitize_register_data(username, password)
        
        if not is_valid:
            for error in errors:
                flash(error, 'error')
            return render_template('register.html')
        
        if role not in ['admin', 'editor', 'viewer']:
            role = 'viewer'
        
        sanitized_username = InputValidator.sanitize_html(username)
        
        if auth_enforcer.register_user(sanitized_username, password, role):
            flash('Inscription réussie ! Vous pouvez maintenant vous connecter', 'success')
            return redirect(url_for('login'))
        else:
            flash('Ce nom d\'utilisateur existe déjà', 'error')
    
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Page de connexion"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        ip_address = request.remote_addr
        
        sql_injection_username, _ = InputValidator.detect_sql_injection(username)
        sql_injection_password, _ = InputValidator.detect_sql_injection(password)
        
        if sql_injection_username:
            audit_logger.log_sql_injection(username, ip_address, username)
            flash('Tentative d\'injection détectée. Accès refusé.', 'error')
            return render_template('login.html')
        
        if sql_injection_password:
            audit_logger.log_sql_injection(username, ip_address, password)
            flash('Tentative d\'injection détectée. Accès refusé.', 'error')
            return render_template('login.html')
        
        sanitized_username = InputValidator.sanitize_html(username)
        
        result = auth_enforcer.check_authentication(sanitized_username, password)
        
        if result['authenticated']:
            flash(f"Connexion réussie ! Bienvenue {result['username']} ({result['role']})", 'success')
            return redirect(url_for('dashboard'))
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


if __name__ == '__main__':
    print("=" * 50)
    print("APPLICATION DE TEST - Security Patterns")
    print("=" * 50)
    print("\nUtilisateurs de test créés :")
    print("  - admin / Admin123! (rôle: admin)")
    print("  - editor / Editor123! (rôle: editor)")
    print("  - viewer / Viewer123! (rôle: viewer)")
    print("\nRoutes disponibles :")
    print("  - /login : Page de connexion")
    print("  - /dashboard : Tableau de bord (authentification requise)")
    print("  - /admin : Page admin (rôle admin + permission admin requis)")
    print("\nTestez le RBAC :")
    print("  - Connectez-vous avec 'viewer' et essayez d'accéder à /admin")
    print("  - Vous devriez recevoir une erreur 403 (Forbidden)")
    print("=" * 50)
    print("\nApplication accessible sur http://localhost:5000")
    print("\nAppuyez sur Ctrl+C pour arrêter\n")
    
    app.run(debug=True, port=5000)
