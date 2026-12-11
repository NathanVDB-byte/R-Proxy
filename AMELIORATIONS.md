# Améliorations possibles

Aucune n'est commencée. L'effort est une estimation : petit, moyen ou grand.

## En priorité

| Amélioration | Pourquoi | Effort |
|---|---|---|
| Taille d'envoi et délais dans le formulaire | évite les erreurs `413` et `504` | petit |
| Vhost par défaut qui refuse les noms inconnus | sinon Nginx répond avec le premier site | petit |
| Backends en `https://` | Proxmox, NAS et autres interfaces d'administration | petit |
| Liste d'adresses IP autorisées par vhost | réserver un site au LAN ou au VPN | petit |
| Tests avec un vrai Nginx, lancés automatiquement | les tests actuels le simulent | moyen |

## Sécurité

| Amélioration | Pourquoi | Effort |
|---|---|---|
| Relecture du code par une autre personne | aucun audit indépendant à ce jour | moyen |
| Option pour désactiver l'éditeur web | limite ce que permet une session volée | petit |
| Journal des actions | savoir quoi a changé et quand | petit |
| En-têtes de sécurité et HSTS en option | protège les visiteurs des sites | petit |
| Authentification devant un site (basic auth ou Authelia) | protège une application faible | moyen |
| `govulncheck` à chaque nouvelle version | repérer les failles connues de Go | petit |

## Confort

| Amélioration | Pourquoi | Effort |
|---|---|---|
| Alerte avant l'expiration d'un certificat | voir un renouvellement en échec | petit |
| Plusieurs versions précédentes d'un vhost | remonter plus loin qu'un cran | petit |
| Export et sauvegarde de la configuration | reconstruire le serveur | moyen |
| Commande `version` | savoir ce qui est installé | petit |
| Paquet `.deb` ou script d'installation | installer et mettre à jour plus vite | moyen |
| Modifier un upstream sans passer par l'éditeur | y compris ceux d'un fichier importé | moyen |
| Recherche dans la liste | utile avec beaucoup de vhosts | petit |

## Plus tard, si le besoin existe

| Amélioration | Pourquoi | Effort |
|---|---|---|
| Relais TCP/UDP (`stream`) | SSH, base de données, serveur de jeu | moyen |
| Certificats `*.domaine` (validation DNS) | dépend du fournisseur DNS | moyen |
| Interface permanente avec comptes et double authentification | plusieurs administrateurs | grand |
| Gestion de plusieurs serveurs | un seul poste pour tout piloter | grand |
