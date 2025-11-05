# Pattern Authentication Enforcer

from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from flask import session, request
import time


class AuthenticationEnforcer:
    """
    Classe centralisée pour gérer l'authentification des utilisateurs.
    Implémente le pattern Authentication Enforcer pour sécuriser l'accès à l'application.
    """
    
    # Durée de validité des sessions (30 minutes)
    SESSION_DURATION = timedelta(minutes=30)
    
    # Nombre maximum de tentatives de connexion échouées avant blocage
    MAX_FAILED_ATTEMPTS = 5
    
    # Durée de blocage après trop de tentatives échouées (en minutes)
    BLOCK_DURATION = timedelta(minutes=15)
    
    def __init__(self, audit_logger=None):
        """
        Initialise l'AuthenticationEnforcer.
        
        Args:
            audit_logger: Instance de SecurityAuditLogger pour logger les événements
        """
        # Stockage des utilisateurs (en mémoire pour l'instant)
        # Format: {username: {'password_hash': hash, 'role': role, ...}}
        self.users = {}
        
        # Stockage des sessions actives
        # Format: {session_id: {'username': username, 'created_at': datetime, 'last_activity': datetime}}
        self.active_sessions = {}
        
        # Suivi des tentatives de connexion échouées
        # Format: {ip_address: {'count': int, 'blocked_until': datetime}}
        self.failed_attempts = {}
        
        # Logger d'audit (sera intégré avec SecurityAuditLogger dans l'exercice 5)
        self.audit_logger = audit_logger
    
    def register_user(self, username, password, role='viewer'):
        """
        Enregistre un nouvel utilisateur avec mot de passe haché.
        
        Args:
            username: Nom d'utilisateur
            password: Mot de passe en clair
            role: Rôle de l'utilisateur (admin, editor, viewer)
            
        Returns:
            bool: True si l'utilisateur a été créé avec succès
        """
        if username in self.users:
            return False
        
        # Hachage du mot de passe avec Werkzeug (PBKDF2)
        password_hash = generate_password_hash(password)
        
        self.users[username] = {
            'password_hash': password_hash,
            'role': role,
            'created_at': datetime.now()
        }
        
        return True
    
    def _log_authentication_event(self, event_type, username, ip_address, success, details=None):
        """
        Log un événement d'authentification.
        
        Args:
            event_type: Type d'événement (LOGIN_ATTEMPT, LOGOUT, etc.)
            username: Nom d'utilisateur (peut être None)
            ip_address: Adresse IP
            success: True si succès, False sinon
            details: Détails supplémentaires (dict)
        """
        if self.audit_logger:
            self.audit_logger.log_event(
                event_type=event_type,
                user=username,
                ip_address=ip_address,
                severity='INFO' if success else 'WARNING',
                details=details or {}
            )
        else:
            # Logging temporaire jusqu'à l'intégration du SecurityAuditLogger
            print(f"[AUDIT] {event_type} - User: {username}, IP: {ip_address}, Success: {success}")
    
    def _is_ip_blocked(self, ip_address):
        """
        Vérifie si une adresse IP est bloquée à cause de trop de tentatives échouées.
        
        Args:
            ip_address: Adresse IP à vérifier
            
        Returns:
            bool: True si l'IP est bloquée
        """
        if ip_address not in self.failed_attempts:
            return False
        
        attempt_info = self.failed_attempts[ip_address]
        
        # Vérifier si le blocage est toujours actif
        if 'blocked_until' in attempt_info:
            if datetime.now() < attempt_info['blocked_until']:
                return True
            else:
                # Le blocage a expiré, réinitialiser
                del attempt_info['blocked_until']
        
        return False
    
    def _record_failed_attempt(self, ip_address):
        """
        Enregistre une tentative de connexion échouée.
        
        Args:
            ip_address: Adresse IP de la tentative
            
        Returns:
            bool: True si l'IP est maintenant bloquée
        """
        if ip_address not in self.failed_attempts:
            self.failed_attempts[ip_address] = {'count': 0}
        
        self.failed_attempts[ip_address]['count'] += 1
        
        # Si on atteint le maximum, bloquer l'IP
        if self.failed_attempts[ip_address]['count'] >= self.MAX_FAILED_ATTEMPTS:
            self.failed_attempts[ip_address]['blocked_until'] = datetime.now() + self.BLOCK_DURATION
            return True
        
        return False
    
    def _reset_failed_attempts(self, ip_address):
        """
        Réinitialise le compteur de tentatives échouées pour une IP.
        
        Args:
            ip_address: Adresse IP à réinitialiser
        """
        if ip_address in self.failed_attempts:
            self.failed_attempts[ip_address]['count'] = 0
            if 'blocked_until' in self.failed_attempts[ip_address]:
                del self.failed_attempts[ip_address]['blocked_until']
    
    def _get_session_id(self):
        """
        Génère ou récupère l'ID de session Flask.
        
        Returns:
            str: ID de session
        """
        if 'session_id' not in session:
            session['session_id'] = f"session_{int(time.time())}_{id(session)}"
        return session['session_id']
    
    def _create_session(self, username):
        """
        Crée une nouvelle session pour un utilisateur.
        
        Args:
            username: Nom d'utilisateur
            
        Returns:
            str: ID de session créé
        """
        session_id = self._get_session_id()
        now = datetime.now()
        
        self.active_sessions[session_id] = {
            'username': username,
            'created_at': now,
            'last_activity': now
        }
        
        session['username'] = username
        session['authenticated'] = True
        
        return session_id
    
    def _update_session_activity(self, session_id):
        """
        Met à jour la dernière activité d'une session.
        
        Args:
            session_id: ID de session
        """
        if session_id in self.active_sessions:
            self.active_sessions[session_id]['last_activity'] = datetime.now()
    
    def _is_session_valid(self, session_id):
        """
        Vérifie si une session est toujours valide (non expirée).
        
        Args:
            session_id: ID de session à vérifier
            
        Returns:
            bool: True si la session est valide
        """
        if session_id not in self.active_sessions:
            return False
        
        session_info = self.active_sessions[session_id]
        last_activity = session_info['last_activity']
        
        # Vérifier si la session a expiré (30 minutes d'inactivité)
        if datetime.now() - last_activity > self.SESSION_DURATION:
            # Session expirée, la supprimer
            del self.active_sessions[session_id]
            return False
        
        return True
    
    def _cleanup_expired_sessions(self):
        """
        Nettoie les sessions expirées de la mémoire.
        """
        expired_sessions = []
        now = datetime.now()
        
        for session_id, session_info in self.active_sessions.items():
            if now - session_info['last_activity'] > self.SESSION_DURATION:
                expired_sessions.append(session_id)
        
        for session_id in expired_sessions:
            del self.active_sessions[session_id]
    
    def check_authentication(self, username=None, password=None):
        """
        Vérifie l'authentification de l'utilisateur.
        Peut être utilisé pour :
        - Vérifier une session existante (si username et password sont None)
        - Authentifier avec username/password
        
        Args:
            username: Nom d'utilisateur (optionnel si session existe)
            password: Mot de passe en clair (optionnel si session existe)
            
        Returns:
            dict: {
                'authenticated': bool,
                'username': str ou None,
                'role': str ou None,
                'message': str
            }
        """
        ip_address = request.remote_addr if request else '127.0.0.1'
        
        # Nettoyer les sessions expirées périodiquement
        self._cleanup_expired_sessions()
        
        # Cas 1: Vérification d'une session existante (pour les routes protégées)
        if username is None and password is None:
            session_id = session.get('session_id')
            
            if not session_id or session_id not in self.active_sessions:
                return {
                    'authenticated': False,
                    'username': None,
                    'role': None,
                    'message': 'Aucune session active'
                }
            
            if not self._is_session_valid(session_id):
                session.clear()
                return {
                    'authenticated': False,
                    'username': None,
                    'role': None,
                    'message': 'Session expirée'
                }
            
            # Session valide, mettre à jour l'activité
            self._update_session_activity(session_id)
            username = self.active_sessions[session_id]['username']
            role = self.users.get(username, {}).get('role', 'viewer')
            
            return {
                'authenticated': True,
                'username': username,
                'role': role,
                'message': 'Session valide'
            }
        
        # Cas 2: Authentification avec username/password
        if not username or not password:
            return {
                'authenticated': False,
                'username': None,
                'role': None,
                'message': 'Username et password requis'
            }
        
        # Vérifier si l'IP est bloquée
        if self._is_ip_blocked(ip_address):
            self._log_authentication_event(
                'LOGIN_ATTEMPT',
                username,
                ip_address,
                False,
                {'reason': 'IP blocked', 'blocked_until': str(self.failed_attempts[ip_address].get('blocked_until'))}
            )
            return {
                'authenticated': False,
                'username': None,
                'role': None,
                'message': f'Trop de tentatives échouées. Bloqué jusqu\'à {self.failed_attempts[ip_address].get("blocked_until")}'
            }
        
        # Vérifier si l'utilisateur existe
        if username not in self.users:
            self._record_failed_attempt(ip_address)
            self._log_authentication_event(
                'LOGIN_ATTEMPT',
                username,
                ip_address,
                False,
                {'reason': 'User not found'}
            )
            return {
                'authenticated': False,
                'username': None,
                'role': None,
                'message': 'Identifiants invalides'
            }
        
        # Vérifier le mot de passe
        stored_hash = self.users[username]['password_hash']
        if not check_password_hash(stored_hash, password):
            is_blocked = self._record_failed_attempt(ip_address)
            self._log_authentication_event(
                'LOGIN_ATTEMPT',
                username,
                ip_address,
                False,
                {'reason': 'Invalid password', 'is_blocked': is_blocked}
            )
            
            message = 'Identifiants invalides'
            if is_blocked:
                message += f'. IP bloquée pour {self.BLOCK_DURATION.seconds // 60} minutes'
            
            return {
                'authenticated': False,
                'username': None,
                'role': None,
                'message': message
            }
        
        # Authentification réussie
        self._reset_failed_attempts(ip_address)
        session_id = self._create_session(username)
        role = self.users[username]['role']
        
        self._log_authentication_event(
            'LOGIN_ATTEMPT',
            username,
            ip_address,
            True,
            {'session_id': session_id}
        )
        
        return {
            'authenticated': True,
            'username': username,
            'role': role,
            'message': 'Authentification réussie'
        }
    
    def logout(self):
        """
        Déconnecte l'utilisateur actuel.
        
        Returns:
            bool: True si déconnexion réussie
        """
        session_id = session.get('session_id')
        username = session.get('username')
        ip_address = request.remote_addr if request else '127.0.0.1'
        
        if session_id and session_id in self.active_sessions:
            del self.active_sessions[session_id]
        
        session.clear()
        
        if username:
            self._log_authentication_event(
                'LOGOUT',
                username,
                ip_address,
                True,
                {}
            )
        
        return True
    
    def get_user_role(self, username):
        """
        Récupère le rôle d'un utilisateur.
        
        Args:
            username: Nom d'utilisateur
            
        Returns:
            str ou None: Rôle de l'utilisateur
        """
        return self.users.get(username, {}).get('role')
    
    def is_authenticated(self):
        """
        Vérifie rapidement si l'utilisateur actuel est authentifié.
        
        Returns:
            bool: True si authentifié
        """
        result = self.check_authentication()
        return result['authenticated']

