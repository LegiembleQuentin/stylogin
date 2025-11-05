# Design Patterns en Sécurité Applicative - TP

Application web sécurisée en Python avec Flask implémentant les Design Patterns de sécurité.

## 📋 Table des matières

- [Installation](#installation)
- [Structure du projet](#structure-du-projet)
- [Exercices](#exercices)
- [Documentation](#documentation)

## 🚀 Installation

### Prérequis

- Python 3.12 ou supérieur
- pip (gestionnaire de packages Python)

### Étapes d'installation

1. **Cloner ou télécharger le projet** et se placer dans le dossier :
```bash
cd security_app
```

2. **Créer un environnement virtuel** dans le dossier du projet :
```bash
python -m venv security_patterns_env
```

3. **Activer l'environnement virtuel** :
   - Windows : `security_patterns_env\Scripts\activate`
   - Linux/Mac : `source security_patterns_env/bin/activate`

4. **Installer les dépendances** :
```bash
pip install -r requirements.txt
```

## 📁 Structure du projet

```
security_app/                 # Dossier du repo Git
├── .gitignore
├── README.md
├── requirements.txt
├── security_patterns_env/     # Environnement virtuel (ignoré par Git, créé localement)
├── app.py                    # Application Flask principale
├── security/                 # Module de sécurité
│   ├── __init__.py
│   ├── authentication.py     # Pattern Authentication Enforcer
│   ├── authorization.py     # Pattern Authorization (RBAC)
│   ├── validation.py         # Pattern Input Validation
│   └── audit.py              # Pattern Security Audit Logging
└── templates/                # Templates HTML
    ├── login.html
    └── dashboard.html
```

**Note** : `security_patterns_env/` est exclu du Git via `.gitignore`. Chaque développeur doit créer son propre environnement virtuel localement.

## 📚 Exercices

### Exercice 1 : Mise en place du projet ✅
- [x] Création de l'environnement virtuel
- [x] Installation des dépendances (Flask, Flask-Login, Werkzeug)
- [x] Création de la structure de fichiers

### Exercice 2 : Pattern Authentication Enforcer ✅
- [x] Implémentation de la classe `AuthenticationEnforcer`
- [x] Gestion des sessions utilisateur (expiration 30 minutes)
- [x] Hachage des mots de passe avec Werkzeug
- [x] Protection contre le brute force (5 tentatives)
- [x] Logging des tentatives de connexion

**Choix d'implémentation** :
- Méthode de hachage utilisée : `werkzeug.security.generate_password_hash()` (PBKDF2)
- Gestion du renouvellement des sessions : Renouvellement automatique à chaque vérification via `_update_session_activity()`
- Protection brute force : Compteur par IP avec blocage de 15 minutes après 5 tentatives échouées

### Exercice 3 : Pattern Authorization (RBAC)
- [ ] Implémentation de la classe `AuthorizationEnforcer`
- [ ] Système de rôles : Admin, Editor, Viewer
- [ ] Méthode `can_access(user, resource, action)`
- [ ] Décorateur `@require_permission`

**Rôles et permissions** :
- **Admin** : read, write, delete, admin
- **Editor** : read, write
- **Viewer** : read

### Exercice 4 : Pattern Input Validation
- [ ] Classe `InputValidator`
- [ ] Validation email (regex)
- [ ] Validation mot de passe (8 caractères min, majuscule, minuscule, chiffre, caractère spécial)
- [ ] Validation nom d'utilisateur (3-20 caractères alphanumériques)
- [ ] Validation age (13-120)
- [ ] Méthode `sanitize_html()` pour protéger contre XSS
- [ ] Détection des tentatives d'injection SQL

### Exercice 5 : Security Audit Logging
- [ ] Classe `SecurityAuditLogger`
- [ ] Logging des tentatives de connexion
- [ ] Logging des changements de permissions
- [ ] Logging des tentatives d'accès non autorisées
- [ ] Logging des anomalies détectées (brute force, injection)

**Format de log** :
```json
{
  "timestamp": "2024-01-01T10:00:00",
  "event_type": "LOGIN_ATTEMPT",
  "user": "john.doe",
  "ip_address": "192.168.1.1",
  "severity": "INFO",
  "details": {"success": true}
}
```

### Exercice 6 : Application complète
- [ ] Intégration de tous les patterns
- [ ] Routes : `/login`, `/dashboard`, `/admin`, `/api/users`
- [ ] Tests de sécurité :
  - [ ] Injection SQL
  - [ ] XSS
  - [ ] Brute Force
  - [ ] Privilege Escalation
  - [ ] Session Hijacking

## 🔒 Tests de sécurité

### Résultats des tests

| Test | Statut | Notes |
|------|--------|-------|
| Injection SQL | ⏳ À tester | |
| XSS | ⏳ À tester | |
| Brute Force | ⏳ À tester | |
| Privilege Escalation | ⏳ À tester | |
| Session Hijacking | ⏳ À tester | |

## 📝 Documentation

### Choix d'implémentation

[À compléter au fur et à mesure de l'implémentation]

### Décisions de sécurité

[À documenter]

## 🧪 Utilisation

### Lancer l'application

```bash
# Depuis le dossier security_app
python app.py
```

L'application sera accessible sur `http://localhost:5000`

**Note** : Assurez-vous que l'environnement virtuel est activé avant de lancer l'application.

### Routes disponibles

- `/login` - Page de connexion
- `/dashboard` - Tableau de bord (authentification requise)
- `/admin` - Page admin (rôle admin requis)
- `/api/users` - API pour créer des utilisateurs (validation requise)

## 📄 Licence

TP académique - Design Patterns en Sécurité Applicative

