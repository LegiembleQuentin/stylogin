# Pattern Input Validation

import re
from html import escape


class InputValidator:
    EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    USERNAME_REGEX = re.compile(r'^[a-zA-Z0-9]{3,20}$')
    
    SQL_INJECTION_PATTERNS = [
        r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE|UNION|SCRIPT)\b)",
        r"(--|#|/\*|\*/)",
        r"(\bOR\b.*=.*)",
        r"(\bAND\b.*=.*)",
        r"('|(\\')|(;)|(\\)|(/\*)|(\*/))",
        r"(\b(CHAR|NCHAR|VARCHAR|NVARCHAR)\s*\()",
        r"(\b(CAST|CONVERT)\s*\()",
        r"(\b(ISNULL|COALESCE)\s*\()",
        r"(\b(WAITFOR|DELAY)\b)",
        r"(\b(BENCHMARK|SLEEP)\b)",
    ]
    
    @staticmethod
    def validate_email(email):
        if not email or not isinstance(email, str):
            return False, "Email invalide"
        
        if len(email) > 254:
            return False, "Email trop long"
        
        if InputValidator.EMAIL_REGEX.match(email):
            return True, None
        return False, "Format d'email invalide"
    
    @staticmethod
    def validate_password(password):
        if not password or not isinstance(password, str):
            return False, "Mot de passe requis"
        
        if len(password) < 8:
            return False, "Le mot de passe doit contenir au moins 8 caractères"
        
        if not re.search(r'[A-Z]', password):
            return False, "Le mot de passe doit contenir au moins une majuscule"
        
        if not re.search(r'[a-z]', password):
            return False, "Le mot de passe doit contenir au moins une minuscule"
        
        if not re.search(r'\d', password):
            return False, "Le mot de passe doit contenir au moins un chiffre"
        
        if not re.search(r'[!@#$%^&*()_+\-=\[\]{};:"\\|,.<>/?]', password):
            return False, "Le mot de passe doit contenir au moins un caractère spécial"
        
        return True, None
    
    @staticmethod
    def validate_username(username):
        if not username or not isinstance(username, str):
            return False, "Nom d'utilisateur requis"
        
        username = username.strip()
        
        if len(username) < 3 or len(username) > 20:
            return False, "Le nom d'utilisateur doit contenir entre 3 et 20 caractères"
        
        if not InputValidator.USERNAME_REGEX.match(username):
            return False, "Le nom d'utilisateur doit contenir uniquement des caractères alphanumériques"
        
        return True, None
    
    @staticmethod
    def validate_age(age):
        if age is None:
            return False, "Age requis"
        
        try:
            age_int = int(age)
        except (ValueError, TypeError):
            return False, "L'age doit être un nombre entier"
        
        if age_int < 13 or age_int > 120:
            return False, "L'age doit être entre 13 et 120 ans"
        
        return True, None
    
    @staticmethod
    def sanitize_html(text):
        if text is None:
            return ""
        
        if not isinstance(text, str):
            text = str(text)
        
        dangerous_chars = {
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#x27;',
            '/': '&#x2F;',
            '&': '&amp;'
        }
        
        sanitized = escape(text)
        
        for char, replacement in dangerous_chars.items():
            sanitized = sanitized.replace(char, replacement)
        
        return sanitized
    
    @staticmethod
    def detect_sql_injection(input_data):
        if not input_data:
            return False, None
        
        if not isinstance(input_data, str):
            input_data = str(input_data)
        
        input_upper = input_data.upper()
        
        for pattern in InputValidator.SQL_INJECTION_PATTERNS:
            if re.search(pattern, input_upper, re.IGNORECASE):
                return True, f"Tentative d'injection SQL détectée: pattern suspect trouvé"
        
        suspicious_patterns = [
            r"(\d+\s*=\s*\d+)",
            r"('.*'.*=.*'.*')",
            r"(\bor\b.*\bor\b)",
            r"(\band\b.*\band\b)",
        ]
        
        for pattern in suspicious_patterns:
            matches = re.findall(pattern, input_upper, re.IGNORECASE)
            if len(matches) > 2:
                return True, "Tentative d'injection SQL détectée: motifs suspects multiples"
        
        return False, None
    
    @staticmethod
    def validate_and_sanitize_register_data(username, password, email=None, age=None):
        errors = []
        
        is_valid, error = InputValidator.validate_username(username)
        if not is_valid:
            errors.append(error)
        
        is_valid, error = InputValidator.validate_password(password)
        if not is_valid:
            errors.append(error)
        
        if email:
            is_valid, error = InputValidator.validate_email(email)
            if not is_valid:
                errors.append(error)
        
        if age:
            is_valid, error = InputValidator.validate_age(age)
            if not is_valid:
                errors.append(error)
        
        sql_injection, sql_error = InputValidator.detect_sql_injection(username)
        if sql_injection:
            errors.append(sql_error)
        
        sql_injection, sql_error = InputValidator.detect_sql_injection(password)
        if sql_injection:
            errors.append(sql_error)
        
        if email:
            sql_injection, sql_error = InputValidator.detect_sql_injection(email)
            if sql_injection:
                errors.append(sql_error)
        
        return len(errors) == 0, errors
