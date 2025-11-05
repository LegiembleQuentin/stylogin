# Application Flask principale pour le TP Design Patterns en Sécurité Applicative

from flask import Flask, render_template, request, redirect, url_for, flash, session
from security.authentication import AuthenticationEnforcer
from security.authorization import AuthorizationEnforcer

app = Flask(__name__)
app.secret_key = 'dev-secret-key-change-in-production'  # À changer en production !

# Initialiser l'AuthenticationEnforcer
auth_enforcer = AuthenticationEnforcer()

# Initialiser l'AuthorizationEnforcer avec l'AuthenticationEnforcer
authz_enforcer = AuthorizationEnforcer(authentication_enforcer=auth_enforcer)

# Créer quelques utilisateurs de test
auth_enforcer.register_user('admin', 'Admin123!', 'admin')
auth_enforcer.register_user('editor', 'Editor123!', 'editor')
auth_enforcer.register_user('viewer', 'Viewer123!', 'viewer')


@app.route('/')
def index():
    """Page d'accueil - redirige vers login ou dashboard"""
    if auth_enforcer.is_authenticated():
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Page de connexion"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        result = auth_enforcer.check_authentication(username, password)
        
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
