# Instructions pour démarrer PostgreSQL avec Docker

## Démarrage de la base de données

```bash
docker-compose up -d
```

Cela démarre PostgreSQL dans un conteneur Docker avec :
- Base de données : `security_app`
- Utilisateur : `security_user`
- Mot de passe : `security_password`
- Port : `5432`

## Vérification

```bash
docker-compose ps
```

## Arrêt

```bash
docker-compose down
```

## Variables d'environnement (optionnel)

Vous pouvez créer un fichier `.env` pour personnaliser la configuration :

```env
DB_HOST=localhost
DB_PORT=5432
DB_NAME=security_app
DB_USER=security_user
DB_PASSWORD=security_password
```

## Connexion à la base de données

```bash
docker exec -it security_patterns_db psql -U security_user -d security_app
```

