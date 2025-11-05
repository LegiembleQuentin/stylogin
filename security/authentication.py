# Pattern Authentication Enforcer

from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from flask import session, request
from security.database import Database
import time


class AuthenticationEnforcer:
    SESSION_DURATION = timedelta(minutes=30)
    MAX_FAILED_ATTEMPTS = 5
    BLOCK_DURATION = timedelta(minutes=15)
    
    def __init__(self, audit_logger=None):
        self.audit_logger = audit_logger
    
    def _log_authentication_event(self, event_type, username, ip_address, success, details=None):
        if self.audit_logger:
            self.audit_logger.log_event(
                event_type=event_type,
                user=username,
                ip_address=ip_address,
                severity='INFO' if success else 'WARNING',
                details=details or {}
            )
        else:
            print(f"[AUDIT] {event_type} - User: {username}, IP: {ip_address}, Success: {success}")
    
    def _is_ip_blocked(self, ip_address):
        attempt = Database.execute_query(
            "SELECT blocked_until FROM failed_attempts WHERE ip_address = %s",
            (ip_address,),
            fetch_one=True
        )
        
        if not attempt:
            return False
        
        if attempt.get('blocked_until'):
            if datetime.now() < attempt['blocked_until']:
                return True
            else:
                Database.execute_query(
                    "UPDATE failed_attempts SET blocked_until = NULL WHERE ip_address = %s",
                    (ip_address,)
                )
        
        return False
    
    def _record_failed_attempt(self, ip_address):
        attempt = Database.execute_query(
            "SELECT count FROM failed_attempts WHERE ip_address = %s",
            (ip_address,),
            fetch_one=True
        )
        
        if not attempt:
            Database.execute_query(
                "INSERT INTO failed_attempts (ip_address, count) VALUES (%s, 1)",
                (ip_address,)
            )
            return False
        
        new_count = attempt['count'] + 1
        is_blocked = False
        
        if new_count >= self.MAX_FAILED_ATTEMPTS:
            blocked_until = datetime.now() + self.BLOCK_DURATION
            Database.execute_query(
                "UPDATE failed_attempts SET count = %s, blocked_until = %s WHERE ip_address = %s",
                (new_count, blocked_until, ip_address)
            )
            is_blocked = True
        else:
            Database.execute_query(
                "UPDATE failed_attempts SET count = %s WHERE ip_address = %s",
                (new_count, ip_address)
            )
        
        return is_blocked
    
    def _reset_failed_attempts(self, ip_address):
        Database.execute_query(
            "UPDATE failed_attempts SET count = 0, blocked_until = NULL WHERE ip_address = %s",
            (ip_address,)
        )
    
    def _get_session_id(self):
        if 'session_id' not in session:
            session['session_id'] = f"session_{int(time.time())}_{id(session)}"
        return session['session_id']
    
    def _create_session(self, username):
        session_id = self._get_session_id()
        now = datetime.now()
        
        Database.execute_query(
            """INSERT INTO sessions (session_id, username, created_at, last_activity)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (session_id) DO UPDATE SET last_activity = %s""",
            (session_id, username, now, now, now)
        )
        
        session['username'] = username
        session['authenticated'] = True
        
        return session_id
    
    def _update_session_activity(self, session_id):
        Database.execute_query(
            "UPDATE sessions SET last_activity = %s WHERE session_id = %s",
            (datetime.now(), session_id)
        )
    
    def _is_session_valid(self, session_id):
        session_data = Database.execute_query(
            "SELECT last_activity FROM sessions WHERE session_id = %s",
            (session_id,),
            fetch_one=True
        )
        
        if not session_data:
            return False
        
        last_activity = session_data['last_activity']
        
        if datetime.now() - last_activity > self.SESSION_DURATION:
            Database.execute_query(
                "DELETE FROM sessions WHERE session_id = %s",
                (session_id,)
            )
            return False
        
        return True
    
    def _cleanup_expired_sessions(self):
        cutoff_time = datetime.now() - self.SESSION_DURATION
        Database.execute_query(
            "DELETE FROM sessions WHERE last_activity < %s",
            (cutoff_time,)
        )
    
    def register_user(self, username, password, role='viewer'):
        try:
            password_hash = generate_password_hash(password)
            Database.execute_query(
                "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
                (username, password_hash, role)
            )
            return True
        except Exception:
            return False
    
    def check_authentication(self, username=None, password=None):
        ip_address = request.remote_addr if request else '127.0.0.1'
        
        self._cleanup_expired_sessions()
        
        if username is None and password is None:
            session_id = session.get('session_id')
            
            if not session_id or not self._is_session_valid(session_id):
                session.clear()
                return {
                    'authenticated': False,
                    'username': None,
                    'role': None,
                    'message': 'Aucune session active'
                }
            
            self._update_session_activity(session_id)
            
            session_data = Database.execute_query(
                "SELECT username FROM sessions WHERE session_id = %s",
                (session_id,),
                fetch_one=True
            )
            
            if not session_data:
                return {
                    'authenticated': False,
                    'username': None,
                    'role': None,
                    'message': 'Session invalide'
                }
            
            username = session_data['username']
            user_data = Database.execute_query(
                "SELECT role FROM users WHERE username = %s",
                (username,),
                fetch_one=True
            )
            
            role = user_data['role'] if user_data else 'viewer'
            
            return {
                'authenticated': True,
                'username': username,
                'role': role,
                'message': 'Session valide'
            }
        
        if not username or not password:
            return {
                'authenticated': False,
                'username': None,
                'role': None,
                'message': 'Username et password requis'
            }
        
        if self._is_ip_blocked(ip_address):
            attempt = Database.execute_query(
                "SELECT blocked_until FROM failed_attempts WHERE ip_address = %s",
                (ip_address,),
                fetch_one=True
            )
            blocked_until = attempt.get('blocked_until') if attempt else None
            
            if self.audit_logger:
                attempt_info = Database.execute_query(
                    "SELECT count FROM failed_attempts WHERE ip_address = %s",
                    (ip_address,),
                    fetch_one=True
                )
                attempt_count = attempt_info.get('count', 0) if attempt_info else 0
                self.audit_logger.log_brute_force(ip_address, attempt_count)
            
            self._log_authentication_event(
                'LOGIN_ATTEMPT',
                username,
                ip_address,
                False,
                {'reason': 'IP blocked', 'blocked_until': str(blocked_until)}
            )
            return {
                'authenticated': False,
                'username': None,
                'role': None,
                'message': f'Trop de tentatives échouées. Bloqué jusqu\'à {blocked_until}'
            }
        
        user_data = Database.execute_query(
            "SELECT password_hash, role FROM users WHERE username = %s",
            (username,),
            fetch_one=True
        )
        
        if not user_data:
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
        
        if not check_password_hash(user_data['password_hash'], password):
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
        
        self._reset_failed_attempts(ip_address)
        session_id = self._create_session(username)
        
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
            'role': user_data['role'],
            'message': 'Authentification réussie'
        }
    
    def logout(self):
        session_id = session.get('session_id')
        username = session.get('username')
        ip_address = request.remote_addr if request else '127.0.0.1'
        
        if session_id:
            Database.execute_query(
                "DELETE FROM sessions WHERE session_id = %s",
                (session_id,)
            )
        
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
        user_data = Database.execute_query(
            "SELECT role FROM users WHERE username = %s",
            (username,),
            fetch_one=True
        )
        return user_data['role'] if user_data else None
    
    def is_authenticated(self):
        result = self.check_authentication()
        return result['authenticated']
