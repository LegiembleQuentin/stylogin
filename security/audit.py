# Pattern Security Audit Logging

import json
import os
from datetime import datetime
from pathlib import Path


class SecurityAuditLogger:
    def __init__(self, log_dir='audit_logs'):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        self.log_file = self.log_dir / f"audit_{datetime.now().strftime('%Y-%m-%d')}.json"
        
        self.event_types = {
            'LOGIN_ATTEMPT': 'INFO',
            'LOGOUT': 'INFO',
            'PERMISSION_CHANGE': 'WARNING',
            'UNAUTHORIZED_ACCESS': 'WARNING',
            'ACCESS_REQUEST': 'INFO',
            'PERMISSION_DENIED': 'WARNING',
            'BRUTE_FORCE_DETECTED': 'ERROR',
            'SQL_INJECTION_DETECTED': 'ERROR',
            'XSS_ATTEMPT_DETECTED': 'ERROR',
            'SESSION_EXPIRED': 'INFO',
            'SESSION_HIJACK_ATTEMPT': 'ERROR'
        }
    
    def log_event(self, event_type, user=None, ip_address=None, severity=None, details=None):
        if details is None:
            details = {}
        
        if severity is None:
            severity = self.event_types.get(event_type, 'INFO')
        
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "user": user,
            "ip_address": ip_address,
            "severity": severity,
            "details": details
        }
        
        self._write_log(log_entry)
        
        if severity in ['ERROR', 'WARNING']:
            print(f"[{severity}] {event_type} - User: {user}, IP: {ip_address}")
    
    def _write_log(self, log_entry):
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                json.dump(log_entry, f, ensure_ascii=False)
                f.write('\n')
        except Exception as e:
            print(f"Erreur lors de l'écriture du log: {e}")
    
    def log_login_attempt(self, username, ip_address, success, details=None):
        event_type = 'LOGIN_ATTEMPT'
        severity = 'INFO' if success else 'WARNING'
        
        log_details = details or {}
        log_details['success'] = success
        
        self.log_event(event_type, username, ip_address, severity, log_details)
    
    def log_logout(self, username, ip_address):
        self.log_event('LOGOUT', username, ip_address, 'INFO', {})
    
    def log_permission_change(self, username, target_user, old_role, new_role, ip_address):
        self.log_event(
            'PERMISSION_CHANGE',
            username,
            ip_address,
            'WARNING',
            {
                'target_user': target_user,
                'old_role': old_role,
                'new_role': new_role
            }
        )
    
    def log_unauthorized_access(self, username, resource, action, ip_address):
        self.log_event(
            'UNAUTHORIZED_ACCESS',
            username,
            ip_address,
            'WARNING',
            {
                'resource': resource,
                'action': action
            }
        )
    
    def log_brute_force(self, ip_address, attempt_count):
        self.log_event(
            'BRUTE_FORCE_DETECTED',
            None,
            ip_address,
            'ERROR',
            {
                'attempt_count': attempt_count,
                'action': 'IP blocked'
            }
        )
    
    def log_sql_injection(self, username, ip_address, input_data):
        self.log_event(
            'SQL_INJECTION_DETECTED',
            username,
            ip_address,
            'ERROR',
            {
                'input_preview': input_data[:100] if input_data else None
            }
        )
    
    def log_xss_attempt(self, username, ip_address, input_data):
        self.log_event(
            'XSS_ATTEMPT_DETECTED',
            username,
            ip_address,
            'ERROR',
            {
                'input_preview': input_data[:100] if input_data else None
            }
        )
    
    def log_session_expired(self, username, ip_address, session_id):
        self.log_event(
            'SESSION_EXPIRED',
            username,
            ip_address,
            'INFO',
            {
                'session_id': session_id
            }
        )
    
    def log_session_hijack_attempt(self, ip_address, session_id):
        self.log_event(
            'SESSION_HIJACK_ATTEMPT',
            None,
            ip_address,
            'ERROR',
            {
                'session_id': session_id
            }
        )
    
    def get_logs_by_date(self, date_str=None):
        if date_str is None:
            date_str = datetime.now().strftime('%Y-%m-%d')
        
        log_file = self.log_dir / f"audit_{date_str}.json"
        
        if not log_file.exists():
            return []
        
        logs = []
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                for line in f:
                    if line.strip():
                        logs.append(json.loads(line))
        except Exception as e:
            print(f"Erreur lors de la lecture des logs: {e}")
        
        return logs
    
    def get_logs_by_severity(self, severity, date_str=None):
        all_logs = self.get_logs_by_date(date_str)
        return [log for log in all_logs if log.get('severity') == severity]
    
    def get_logs_by_event_type(self, event_type, date_str=None):
        all_logs = self.get_logs_by_date(date_str)
        return [log for log in all_logs if log.get('event_type') == event_type]
