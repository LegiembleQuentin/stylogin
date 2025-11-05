# Réponses aux questions de l'Exercice 2

## 1. Quelle méthode de hachage utilisez-vous et pourquoi ?

**Réponse :**

J'utilise **PBKDF2** (Password-Based Key Derivation Function 2) via `werkzeug.security.generate_password_hash()`.

**Pourquoi cette méthode ?**

- **Sécurité** : PBKDF2 est une fonction de dérivation de clé recommandée par les standards (NIST, OWASP). Elle applique plusieurs itérations (par défaut 260,000 chez Werkzeug) avec un sel aléatoire, ce qui rend les attaques par force brute très coûteuses.
- **Simplicité** : Intégrée dans Werkzeug, pas besoin de gérer le sel et les itérations manuellement.
- **Robustesse** : Résistante aux attaques par dictionnaire et rainbow tables grâce au sel unique par mot de passe.

**En pratique :** Chaque mot de passe est transformé en une chaîne de caractères unique qui ne peut pas être inversée. Même si la base de données est compromise, les mots de passe restent protégés.

---

## 2. Comment gérez-vous le renouvellement des sessions ?

**Réponse :**

Le renouvellement des sessions est **automatique et transparent**.

**Mécanisme :**

1. **Création de session** : Lors de la connexion, une session est créée avec deux timestamps :
   - `created_at` : Date de création
   - `last_activity` : Dernière activité (initialisée à la création)

2. **Renouvellement automatique** : À chaque vérification d'authentification via `check_authentication()`, la méthode `_update_session_activity()` met à jour automatiquement `last_activity` avec l'heure actuelle.

3. **Expiration** : La session expire si `last_activity` est antérieur à 30 minutes. Si l'utilisateur reste actif (fait des requêtes), sa session est automatiquement prolongée.

**Avantage :** L'utilisateur n'a pas besoin de se reconnecter tant qu'il reste actif. La session ne se renouvelle que s'il y a activité, ce qui est plus sécurisé qu'un renouvellement systématique.

**Code clé :** `_update_session_activity()` appelée dans `check_authentication()` quand la session est valide.

---

## 3. Que se passe-t-il après 5 tentatives de connexion échouées ?

**Réponse :**

L'adresse IP est **bloquée pendant 15 minutes**.

**Processus détaillé :**

1. **Compteur par IP** : Chaque tentative échouée (mauvais mot de passe ou utilisateur inexistant) incrémente un compteur associé à l'adresse IP du client.

2. **Déclenchement du blocage** : À la 5ème tentative échouée, l'IP est automatiquement bloquée.

3. **Durée du blocage** : L'IP reste bloquée pendant 15 minutes. Une fois ce délai écoulé, elle peut réessayer.

4. **Réinitialisation** : Si une connexion réussit avant d'atteindre 5 tentatives, le compteur est réinitialisé à zéro pour cette IP.

5. **Message à l'utilisateur** : Lors d'une tentative avec une IP bloquée, un message clair indique la durée restante du blocage.

**Pourquoi cette approche ?**

- **Protection contre le brute force** : Empêche les attaques automatisées qui tentent de deviner les mots de passe.
- **Délai raisonnable** : 15 minutes suffisent pour décourager les attaques sans bloquer définitivement les utilisateurs légitimes qui font des erreurs.
- **Suivi par IP** : Évite de bloquer tous les utilisateurs si un seul est compromis.

**Note :** En production, on pourrait ajouter un mécanisme de déblocage manuel ou un CAPTCHA après quelques tentatives.

