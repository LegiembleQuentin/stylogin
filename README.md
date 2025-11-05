# Application Web Sécurisée - Design Patterns en Sécurité

Application Flask implémentant les Design Patterns de sécurité applicative : Authentication Enforcer, Authorization RBAC, Input Validation et Security Audit Logging.

## Installation

### Prérequis
- Python 3.12 ou supérieur
- Docker et Docker Compose
- pip

### Installation locale

1. Se placer dans le dossier du projet :
```bash
cd security_app
```

2. Créer et activer l'environnement virtuel :
```bash
python -m venv security_patterns_env
# Windows :
security_patterns_env\Scripts\activate
# Linux/Mac :
source security_patterns_env/bin/activate
```

3. Installer les dépendances :
```bash
pip install -r requirements.txt
```

### Installation avec Docker

```bash
docker-compose up -d
```

L'application sera accessible sur `http://localhost:5000`

## Utilisation

### Lancer l'application (sans Docker)

1. Démarrer PostgreSQL :
```bash
docker-compose up -d postgres
```

2. Lancer l'application Flask :
```bash
python app.py
```

### Comptes de test

L'application crée automatiquement trois comptes :
- Admin : `admin` / `Admin123!`
- Editor : `editor` / `Editor123!`
- Viewer : `viewer` / `Viewer123!`

### Routes disponibles

- `/login` - Page de connexion
- `/register` - Page d'inscription (nouveaux utilisateurs = rôle "viewer")
- `/dashboard` - Tableau de bord (authentification requise)
- `/admin` - Page administrateur (rôle admin requis)
- `/api/users` - API REST pour créer des utilisateurs (admin requis)

## Réponses aux questions (Exercice 2)

### 1. Quelle méthode de hachage utilisez-vous et pourquoi ?

Nous utilisons PBKDF2 via `werkzeug.security.generate_password_hash()`. PBKDF2 transforme un mot de passe en une chaîne sécurisée en utilisant plusieurs itérations (260000 par défaut) et un sel aléatoire unique pour chaque mot de passe. Cela rend les attaques par force brute et les tables arc-en-ciel très difficiles.

### 2. Comment gérez-vous le renouvellement des sessions ?

Le renouvellement est automatique. À chaque vérification de session via `check_authentication()`, la méthode `_update_session_activity()` met à jour le timestamp `last_activity` dans la base de données. La session reste valide tant que la dernière activité date de moins de 30 minutes. Si l'utilisateur reste actif, sa session est automatiquement renouvelée.

### 3. Que se passe-t-il après 5 tentatives de connexion échouées ?

Après 5 tentatives échouées depuis la même IP :
- L'IP est bloquée pendant 15 minutes dans la base de données
- L'événement est loggé dans les logs d'audit (`BRUTE_FORCE_DETECTED`)
- Toutes les nouvelles tentatives depuis cette IP sont rejetées jusqu'à expiration
- Le compteur est réinitialisé après une connexion réussie

## Design Patterns implémentés

### Authentication Enforcer
Gestion centralisée de l'authentification : sessions (expiration 30 min), hachage Werkzeug, protection brute force (blocage après 5 tentatives), logging.

### Authorization (RBAC)
Système de rôles avec permissions :
- **Admin** : read, write, delete, admin
- **Editor** : read, write
- **Viewer** : read

Décorateur `@require_permission` pour protéger les routes.

### Input Validation
Validation des entrées : email (regex), mot de passe (8 caractères min, majuscule, minuscule, chiffre, caractère spécial), username (3-20 caractères alphanumériques), age (13-120).

Protection injections : `sanitize_html()` échappe les caractères dangereux, `detect_sql_injection()` détecte les tentatives SQL.

### Security Audit Logging
Enregistrement de tous les événements de sécurité dans des fichiers JSON journaliers (`audit_logs/audit_YYYY-MM-DD.json`) : tentatives de connexion, changements de permissions, accès non autorisés, anomalies détectées.

## Sécurités supplémentaires

- Rate Limiting : 200/heure et 50/minute par défaut, 5/minute sur `/login` et `/register`
- Ban IP automatique : blocage temporaire (3 minutes) lors de dépassement de rate limit ou détection d'injection SQL
- Base de données PostgreSQL : requêtes paramétrées pour prévenir les injections SQL
- Protection manipulation de rôle : nouveaux utilisateurs automatiquement assignés au rôle "viewer"

## Protection contre les attaques

- Injection SQL : Détection et blocage automatique
- XSS : Sanitization HTML de toutes les entrées
- Force brute : Blocage après 5 tentatives
- Privilege Escalation : Vérification systématique des permissions côté serveur
- Session Hijacking : Expiration automatique et renouvellement des sessions

## Logs

- `logs/app.log` : Logs généraux de l'application
- `audit_logs/audit_YYYY-MM-DD.json` : Logs d'audit de sécurité au format JSON

