<p align="center"><img src="assets/logo.png" alt="R-Proxy" width="260"></p>

# R-Proxy

Gère des reverse proxies Nginx sur Debian, en ligne de commande ou avec une
interface web ouverte à la demande à travers SSH. Pas de PHP, de base de
données, de service permanent ni de règle `sudoers`.

- Créer, activer, désactiver et supprimer des vhosts
- Un backend en direct, ou plusieurs avec un `upstream`
- Certificats Let's Encrypt : demande, liste et nettoyage
- Éditeur de configuration avec `nginx -t` et retour arrière
- Reprise des vhosts existants

## Sommaire

[Comment ça fonctionne](#comment-ça-fonctionne) ·
[Installation](#installation) ·
[Interface web](#interface-web) ·
[Ligne de commande](#ligne-de-commande) ·
[Plusieurs backends](#plusieurs-backends) ·
[Modifier un vhost](#modifier-un-vhost) ·
[Reprendre des vhosts](#reprendre-des-vhosts-existants) ·
[Certificats](#certificats) ·
[Limites](#limites) ·
[Sécurité](#sécurité) ·
[Dépannage](#dépannage) ·
[Désinstaller](#désinstaller) ·
[Compiler](#compiler) ·
[Structure du dépôt](#structure-du-dépôt)

## Comment ça fonctionne

`rproxy` est **un seul programme**, installé sur le serveur Nginx et lancé avec
`sudo`. Il s'exécute le temps d'une commande puis s'arrête : aucun service ne
tourne en permanence et aucun port n'est ouvert, sauf pendant que l'interface web
est active.

Il travaille sur les fichiers de Nginx, comme vous le feriez à la main :

| Fichier ou dossier | Utilisation |
|---|---|
| `/etc/nginx/sites-available/` | un fichier de configuration par vhost |
| `/etc/nginx/sites-enabled/` | un lien vers ce fichier : le vhost est actif |
| `/etc/letsencrypt/` | lecture des certificats ; suppression par `certbot` |
| `/run/rproxy.lock` | évite deux modifications en même temps |

Chaque modification suit les mêmes étapes :

1. vérifier les valeurs saisies (domaine, adresse, port, noms de fichiers) ;
2. tester la configuration actuelle avec `nginx -t` ;
3. écrire le fichier et le lien ;
4. tester de nouveau, puis recharger Nginx (`systemctl reload nginx`) ;
5. **en cas d'échec à une étape, remettre les fichiers dans leur état d'avant.**

Un vhost créé par `rproxy` ressemble à ceci :

```nginx
# Géré par rproxy. Ne pas modifier la ligne suivante.
# rproxy: {"domain":"app.mondomaine.fr","host":"10.0.0.5","port":8080}
server {
    listen 80;
    listen [::]:80;
    server_name app.mondomaine.fr;

    location / {
        proxy_pass http://10.0.0.5:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
    }
}
```

Les deux premières lignes sont des commentaires : **c'est ce qui indique à
`rproxy` que le fichier lui appartient.** Il ne modifie jamais un fichier qui ne
les porte pas, sauf si vous l'[importez](#reprendre-des-vhosts-existants).
Les WebSockets passent sans réglage supplémentaire.

L'**interface web** est le même programme, lancé avec `rproxy ui`. Il écoute
uniquement sur `127.0.0.1` du serveur, et vous l'atteignez depuis votre poste par
un tunnel SSH. Chaque lancement génère un jeton aléatoire, affiché dans le
terminal, nécessaire pour ouvrir l'interface. Elle n'utilise aucun JavaScript et
s'arrête avec Ctrl+C, à la fermeture de la session SSH, ou après 30 minutes sans
activité.

## Installation

### Prérequis

- Un serveur **Debian ou dérivé** (Ubuntu…) avec Nginx installé depuis les
  paquets de la distribution, donc avec `sites-available` et `sites-enabled`.
- Un accès SSH par un utilisateur autorisé à utiliser `sudo`.
- Pour l'interface web : le client `ssh` de votre poste (inclus dans Windows 10
  et 11, macOS et Linux).
- Pour compiler : [Go](https://go.dev/dl/) 1.22 ou plus récent.

### Sur le serveur

```bash
sudo apt update
sudo apt install -y nginx certbot python3-certbot-nginx
```

Certbot n'est utile que pour le HTTPS. Sur Debian, `sudo` n'est pas toujours
installé : en root, `apt install sudo`, puis `adduser utilisateur sudo`.

### Le programme

[Compilez](#compiler) `rproxy`, puis copiez-le sur le serveur depuis ce dossier :

```powershell
scp dist/rproxy utilisateur@192.168.1.10:/tmp/
```

Sur le serveur :

```bash
sudo install -o root -g root -m 755 /tmp/rproxy /usr/local/bin/rproxy
rproxy help
```

La même procédure sert à mettre à jour. Arrêtez l'interface avant.

## Interface web

**Sous Windows**

1. Copier `rproxy.cmd.example` en `rproxy.cmd`, et y mettre l'utilisateur et
   l'adresse du serveur.
2. Double-cliquer sur `rproxy.cmd` et saisir le mot de passe `sudo`.
3. Ouvrir l'adresse affichée (Ctrl+clic dans Windows Terminal).
4. Ctrl+C pour arrêter.

**Sous Linux ou macOS**

```bash
ssh -t -L 127.0.0.1:8080:127.0.0.1:8080 utilisateur@serveur sudo /usr/local/bin/rproxy ui
```

Le port doit être le même des deux côtés du tunnel. Pour en changer :
`rproxy ui --port 9090`, et adaptez le tunnel. `--idle 1h` modifie le délai
d'arrêt automatique.

## Ligne de commande

```bash
sudo rproxy list
sudo rproxy add app.mondomaine.fr --to 10.0.0.5:8080
sudo rproxy add app.mondomaine.fr --to 10.0.0.5:8080 --alias www.mondomaine.fr --https --email moi@exemple.fr
sudo rproxy https app.mondomaine.fr
sudo rproxy disable app.mondomaine.fr
sudo rproxy enable app.mondomaine.fr
sudo rproxy remove app.mondomaine.fr
sudo rproxy import                      # liste ce qui peut être repris
sudo rproxy import app.mondomaine.fr
sudo rproxy cert list
sudo rproxy cert delete ancien.mondomaine.fr
```

`list` affiche aussi les `upstream` de la configuration.

`--https` et la commande `https` acceptent les conditions d'utilisation de
Let's Encrypt. Sans `--email`, le certificat est demandé sans adresse de contact :
vous ne recevrez pas les alertes d'expiration.

## Plusieurs backends

Un backend par ligne dans l'interface. Une seule ligne donne un `proxy_pass`
direct, plusieurs créent un `upstream`.

```
10.0.0.5:8080 poids=2
10.0.0.6:8080
10.0.0.7:8080 secours
```

En ligne de commande, les backends sont séparés par des virgules :

```bash
sudo rproxy add app.mondomaine.fr --to "10.0.0.5:8080 poids=2,10.0.0.6:8080" --method least_conn --keepalive 32
```

| Option | Effet |
|---|---|
| `poids=N` | le serveur reçoit proportionnellement plus de requêtes |
| `secours` | ne sert que si les autres sont indisponibles (incompatible avec `ip_hash`) |
| `--method least_conn` | choisit le serveur qui a le moins de connexions |
| `--method ip_hash` | un même client va toujours vers le même serveur |
| `--max-fails`, `--fail-timeout` | après N échecs, le serveur est écarté pendant la durée indiquée (en secondes) |
| `--keepalive` | connexions gardées ouvertes vers les backends |

Pour passer un vhost existant sur plusieurs backends : **Modifier**, puis
**Régénérer**.

## Modifier un vhost

Le bouton **Modifier** propose :

- **Configuration Nginx** : édition libre du fichier, testée avec `nginx -t`
  avant d'être appliquée. En cas d'erreur, l'ancienne reste en place.
- **Régénérer** : repart du modèle avec de nouveaux alias et backends. Les ajouts
  manuels sont remplacés. Indisponible pour un fichier importé ou modifié à la
  main que le modèle ne sait pas reproduire.
- **Restaurer** : revient à la version précédente (une seule est conservée, dans
  le fichier `.bak`).

`nginx -t` détecte les erreurs de syntaxe, pas une configuration correcte mais
qui ne fait pas ce que vous voulez : vérifiez le site après une modification.

## Reprendre des vhosts existants

Dans l'interface, la carte **Vhosts à importer** propose un bouton par vhost.

L'import ajoute deux lignes de commentaire en tête du fichier, sans changer la
configuration Nginx. L'original est copié dans un fichier `.orig`, que Nginx ne
lit pas et que `rproxy` ne modifie plus : vous pouvez le supprimer une fois
l'import vérifié.

Le nom du fichier est libre. Un vhost nommé `<domaine>.conf` est désigné par son
domaine, les autres par le nom complet du fichier (`sudo rproxy import monapp`).

Sont repris les fichiers qui ont un bloc `server` et un `proxy_pass`,
`fastcgi_pass`, `uwsgi_pass`, `grpc_pass` ou `scgi_pass`. Les autres sont listés
avec la raison du refus. Un fichier posé directement dans `sites-enabled` est
déplacé dans `sites-available` et remplacé par un lien.

Les `upstream` de `nginx.conf`, `conf.d`, `sites-available` et `sites-enabled`
sont affichés. Ceux de `nginx.conf` et de `conf.d` sont en lecture seule.

## Certificats

La page **Certificats** liste les domaines, l'expiration et les fichiers qui
utilisent chaque certificat. Seul un certificat qu'aucune configuration Nginx ne
cite peut être supprimé, vhosts désactivés compris. Un autre service (mail,
VPN…) peut s'en servir sans que rproxy le sache : vérifiez avant.

Supprimer un vhost **conserve son certificat** : retrouvez-le ici pour le
nettoyer.

Un certificat demande un domaine public qui pointe vers le serveur, avec les
ports 80 et 443 accessibles. Le renouvellement est assuré par Certbot, pas par
`rproxy` : vérifiez-le avec `sudo certbot renew --dry-run`.

## Limites

- Les nouveaux vhosts joignent leur backend en HTTP uniquement.
- Les réglages par défaut de Nginx s'appliquent : envois limités à 1 Mo
  (`client_max_body_size`) et délai de 60 s. Ajustez-les dans l'éditeur.
- HTTP et HTTPS uniquement, pas de relais TCP/UDP.
- Un seul administrateur, sans historique des changements.
- `rproxy` publie vos applications, il ne les protège pas.

Les évolutions envisagées sont dans [AMELIORATIONS.md](AMELIORATIONS.md).

## Sécurité

- L'interface n'écoute que sur `127.0.0.1`. Ne la publiez jamais à travers Nginx.
- Connectez-vous en SSH par clé, avec un utilisateur et `sudo`, sans connexion
  root ni mot de passe.
- L'éditeur permet d'agir en root (une configuration Nginx le peut) : quiconque
  accède à l'interface doit être traité comme administrateur.
- L'adresse avec `?token=` donne accès à l'interface tant qu'elle tourne : ne la
  partagez pas.
- Le code n'a pas fait l'objet d'un audit indépendant.

## Dépannage

| Symptôme | Cause probable |
|---|---|
| `sudo: unable to resolve host MON-SERVEUR` | le nom du serveur manque dans `/etc/hosts` : ajouter `127.0.1.1   MON-SERVEUR` |
| `address already in use` | une ancienne interface tourne encore, ou le port est pris : `sudo pkill -f "rproxy ui"` ou `--port` |
| `Accès refusé` dans le navigateur | ouvrir l'adresse **avec** `?token=` affichée dans le terminal |
| `nginx -t a échoué` | le message de Nginx est affiché ; les fichiers sont déjà remis en l'état |
| Un vhost n'apparaît pas | il n'a pas été créé par `rproxy` : voir **Vhosts à importer**, ou `sudo rproxy import` |
| `certbot a échoué` | domaine non public, ou ports 80/443 inaccessibles depuis Internet |
| `413 Request Entity Too Large` | ajouter `client_max_body_size 100m;` dans l'éditeur |

## Désinstaller

```bash
sudo rm /usr/local/bin/rproxy
```

Les vhosts restent des fichiers Nginx ordinaires et continuent de fonctionner.
Les deux lignes de commentaire en tête sont sans effet, vous pouvez les laisser.
Les fichiers `.bak` et `.orig` sont des copies que vous pouvez supprimer.

## Compiler

Avec [Go](https://go.dev/dl/) 1.22 ou plus récent, sous PowerShell :

```powershell
go test ./...
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -trimpath -o dist/rproxy .
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
```

Sous Linux : `CGO_ENABLED=0 go build -trimpath -o dist/rproxy .`

Les tests simulent Nginx, systemctl et Certbot : essayez aussi une nouvelle
version sur une VM avant la production. Pour cela, lancez un faux backend sur la
VM :

```bash
python3 -m http.server 9000 --bind 127.0.0.1
```

Puis, dans une autre session :

```bash
sudo rproxy add test.lab.local --to 127.0.0.1:9000
curl -H "Host: test.lab.local" http://127.0.0.1/
```

## Structure du dépôt

| Fichier | Rôle |
|---|---|
| `main.go` | commandes et options |
| `manager.go`, `files.go` | lecture et écriture des vhosts, tests et retour arrière |
| `validate.go`, `pool.go` | contrôle des saisies, backends et upstreams |
| `editor.go`, `import.go` | édition, restauration, import |
| `certs.go` | certificats Let's Encrypt |
| `web.go`, `ui.html` | interface web |
| `*_test.go` | tests |
| `rproxy.cmd.example` | lanceur Windows |
