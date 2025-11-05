# Pattern Authorization (RBAC)

from functools import wraps
from flask import abort, request, session


class AuthorizationEnforcer:
    """
    Classe centralisée pour gérer l'autorisation des utilisateurs.
    Implémente le pattern RBAC (Role-Based Access Control) pour contrôler
    l'accès aux ressources selon les rôles et permissions.
    """
    
    # Définition des permissions par rôle
    ROLE_PERMISSIONS = {
        'admin': ['read', 'write', 'delete', 'admin'],
        'editor': ['read', 'write'],
        'viewer': ['read']
    }
    
    def __init__(self, authentication_enforcer=None, audit_logger=None):
        """
        Initialise l'AuthorizationEnforcer.
        
        Args:
            authentication_enforcer: Instance de AuthenticationEnforcer pour vérifier l'authentification
            audit_logger: Instance de SecurityAuditLogger pour logger les événements
        """
        self.auth_enforcer = authentication_enforcer
        self.audit_logger = audit_logger
    
    def _get_user_role(self, user):
        """
        Récupère le rôle d'un utilisateur.
        
        Args:
            user: Peut être un username (str) ou un dict avec une clé 'role'
            
        Returns:
            str ou None: Rôle de l'utilisateur
        """
        if isinstance(user, dict):
            return user.get('role')
        elif isinstance(user, str):
            # Si c'est un username, récupérer le rôle depuis l'authentication enforcer
            if self.auth_enforcer:
                return self.auth_enforcer.get_user_role(user)
            return None
        return None
    
    def _log_authorization_event(self, event_type, user, resource, action, granted):
        """
        Log un événement d'autorisation.
        
        Args:
            event_type: Type d'événement (ACCESS_REQUEST, PERMISSION_DENIED, etc.)
            user: Nom d'utilisateur
            resource: Ressource demandée
            action: Action demandée
            granted: True si l'accès a été accordé
        """
        if self.audit_logger:
            self.audit_logger.log_event(
                event_type=event_type,
                user=user,
                ip_address=request.remote_addr if request else '127.0.0.1',
                severity='INFO' if granted else 'WARNING',
                details={
                    'resource': resource,
                    'action': action,
                    'granted': granted
                }
            )
        else:
            # Logging temporaire jusqu'à l'intégration du SecurityAuditLogger
            status = "GRANTED" if granted else "DENIED"
            print(f"[AUDIT] {event_type} - User: {user}, Resource: {resource}, Action: {action}, Status: {status}")
    
    def can_access(self, user, resource, action):
        """
        Vérifie si un utilisateur a la permission d'effectuer une action sur une ressource.
        
        Args:
            user: Peut être un username (str), un dict avec 'role', ou None pour utiliser la session courante
            resource: Nom de la ressource (ex: 'users', 'admin', 'dashboard')
            action: Action demandée ('read', 'write', 'delete', 'admin')
            
        Returns:
            bool: True si l'utilisateur a la permission, False sinon
        """
        # Si user est None, essayer de récupérer depuis la session
        if user is None:
            if not self.auth_enforcer:
                return False
            
            auth_result = self.auth_enforcer.check_authentication()
            if not auth_result['authenticated']:
                return False
            
            user_role = auth_result['role']
            username = auth_result['username']
        else:
            user_role = self._get_user_role(user)
            username = user if isinstance(user, str) else user.get('username', 'unknown')
        
        # Vérifier si le rôle existe
        if not user_role or user_role not in self.ROLE_PERMISSIONS:
            self._log_authorization_event(
                'ACCESS_REQUEST',
                username,
                resource,
                action,
                False
            )
            return False
        
        # Récupérer les permissions du rôle
        role_permissions = self.ROLE_PERMISSIONS[user_role]
        
        # Vérifier si l'action est autorisée
        has_permission = action in role_permissions
        
        # Log l'événement
        self._log_authorization_event(
            'ACCESS_REQUEST',
            username,
            resource,
            action,
            has_permission
        )
        
        return has_permission
    
    def require_permission(self, resource, action):
        """
        Décorateur pour protéger une route Flask en vérifiant les permissions.
        
        Usage:
            @app.route('/admin')
            @authz_enforcer.require_permission('admin', 'admin')
            def admin_page():
                return "Page admin"
        
        Args:
            resource: Nom de la ressource à protéger
            action: Action requise ('read', 'write', 'delete', 'admin')
            
        Returns:
            decorator: Décorateur Flask
        """
        def decorator(func):
            @wraps(func)
            def wrapper(*args, **kwargs):
                # Vérifier l'authentification d'abord
                if not self.auth_enforcer:
                    abort(401, "Authentication enforcer not configured")
                
                auth_result = self.auth_enforcer.check_authentication()
                if not auth_result['authenticated']:
                    self._log_authorization_event(
                        'UNAUTHORIZED_ACCESS',
                        None,
                        resource,
                        action,
                        False
                    )
                    abort(401, "Authentication required")
                
                # Vérifier les permissions
                user_role = auth_result['role']
                username = auth_result['username']
                
                if not self.can_access({'role': user_role, 'username': username}, resource, action):
                    self._log_authorization_event(
                        'PERMISSION_DENIED',
                        username,
                        resource,
                        action,
                        False
                    )
                    abort(403, f"Access denied: insufficient permissions for {action} on {resource}")
                
                # Permission accordée, exécuter la fonction
                return func(*args, **kwargs)
            
            return wrapper
        return decorator
    
    def get_user_permissions(self, user):
        """
        Récupère toutes les permissions d'un utilisateur.
        
        Args:
            user: Peut être un username (str) ou un dict avec une clé 'role'
            
        Returns:
            list: Liste des permissions de l'utilisateur
        """
        role = self._get_user_role(user)
        if role and role in self.ROLE_PERMISSIONS:
            return self.ROLE_PERMISSIONS[role].copy()
        return []
    
    def has_role(self, user, role):
        """
        Vérifie si un utilisateur a un rôle spécifique.
        
        Args:
            user: Peut être un username (str) ou un dict avec une clé 'role'
            role: Rôle à vérifier
            
        Returns:
            bool: True si l'utilisateur a le rôle
        """
        user_role = self._get_user_role(user)
        return user_role == role
    
    def is_admin(self, user):
        """
        Vérifie si un utilisateur est administrateur.
        
        Args:
            user: Peut être un username (str) ou un dict avec une clé 'role'
            
        Returns:
            bool: True si l'utilisateur est admin
        """
        return self.has_role(user, 'admin')
