# Padding oracle sur AES-CBC

Lab du module *Protocoles de sécurité et cryptanalyse* (EMSI).

On monte une petite application qui chiffre son cookie de session en AES-128-CBC.
À cause de la façon dont le serveur répond à un remplissage (padding) invalide,
un attaquant peut déchiffrer le cookie puis en forger un qui lui donne le rôle
`admin`, sans jamais connaître la clé. On rejoue ensuite la même attaque contre
la même application passée en AES-256-GCM, et elle ne marche plus.

Tout tourne en local. Rien n'est envoyé sur le réseau.

## Objectif

- Comprendre ce qu'est un oracle de padding et pourquoi il casse AES-CBC.
- L'exploiter pour déchiffrer un cookie et escalader en administrateur.
- Voir concrètement pourquoi un mode authentifié (AEAD, ici AES-GCM) ferme la faille.

## Prérequis

- Python 3.11 ou plus.
- Les dépendances du fichier `requirements.txt` (Flask, cryptography, requests).

Installation :

```bash
python -m pip install -r requirements.txt
```

`make install` fait la même chose.

## Lancer le serveur vulnérable

```bash
make vuln
```

Il écoute sur `http://127.0.0.1:5000`. Deux routes :

- `POST /login` avec un nom d'utilisateur quelconque pose un cookie `session`
  valant `base64( IV + AES-CBC("user=<nom>&role=user") )`.
- `GET /` lit le cookie, le déchiffre, vérifie le padding, et répond
  différemment selon le résultat :
  - padding invalide → `403 {"error":"bad padding"}`
  - padding valide → `200` avec le texte déchiffré (et le panneau admin si le
    rôle est `admin`).

Cette différence de réponse est l'oracle.

## Lancer l'attaque

Dans un autre terminal, serveur vulnérable démarré :

```bash
make attack
```

Le script se connecte d'abord (`/login`) pour récupérer un cookie `role=user`,
puis :

1. **déchiffre** le cookie octet par octet, en ne lisant que la réponse de
   l'oracle ;
2. **forge** un cookie qui déchiffre en `user=admin&role=admin` ;
3. **vérifie** que `GET /` renvoie le panneau admin.

On peut aussi viser un cookie précis :

```bash
python attack/padding_oracle.py --url http://127.0.0.1:5000 --cookie <base64>
```

## Lancer la version corrigée

```bash
make fixed      # serveur AES-GCM sur http://127.0.0.1:5001
python attack/padding_oracle.py --url http://127.0.0.1:5001 --login guest
```

L'attaque s'arrête tout de suite : aucun octet n'est récupéré.

## Tout enchaîner

```bash
make demo
```

`demo.py` démarre le serveur vulnérable, lance l'attaque complète, puis démarre
le serveur corrigé et rejoue l'attaque contre lui. Un seul tableau de bilan à la
fin. C'est la commande à utiliser pour une démonstration.

Vérifier juste la logique de l'attaque, sans serveur :

```bash
make selftest
```

## Ce qu'on observe

Contre le serveur CBC, l'attaque déchiffre le cookie puis obtient le panneau
admin. Elle demande quelques milliers de requêtes à l'oracle (de l'ordre de 128
essais par octet, et non 2^128), pas une recherche de clé par force brute. Le
compteur de requêtes affiché le montre.

Contre le serveur GCM, la réponse est la même (`400`) quelle que soit la
modification du cookie. L'attaque ne distingue plus un padding correct d'un
padding incorrect, donc elle n'avance pas.

La raison : AES-GCM est un mode **authentifié (AEAD)**. Il vérifie un tag
d'intégrité **avant** tout déchiffrement exploitable. Si un seul bit du chiffré
change, le tag ne correspond plus et le message entier est rejeté, de la même
manière à chaque fois. Il n'y a d'ailleurs plus d'étape de remplissage à sonder.
C'est l'une des raisons pour lesquelles TLS 1.3 a retiré les suites CBC et ne
garde que des modes authentifiés.

## Limites

- Le lab est volontairement minimal : clé fixe par processus, un seul utilisateur
  à la fois, pas de base de données. Il sert à montrer le mécanisme, pas à être
  une vraie application.
- Les serveurs ne doivent jamais être exposés en dehors de `127.0.0.1`. Le
  serveur vulnérable fuit de l'information par construction.
- L'attaque suppose que l'oracle reste joignable et stable. Une application
  réelle qui limite le débit des requêtes ou qui renvoie la même erreur partout
  rendrait l'exploitation beaucoup plus lente, voire impossible.

## Arborescence

Ce dossier `code/` contient le lab exécutable :

```
code/
  app/
    server_vuln.py    serveur AES-128-CBC, laisse fuir le résultat du padding
    server_fixed.py   même application en AES-256-GCM, sans oracle
    crypto_utils.py   pad/unpad PKCS#7, AES-CBC et AES-GCM
    templates/        pages HTML (login, espace membre, panneau admin, erreurs)
    static/           feuille de style
  attack/
    padding_oracle.py l'attaque : déchiffrement + forge
  demo.py             scénario complet de bout en bout
  evidence/           dossier pour vos propres captures
  requirements.txt
  Makefile
```

Le rapport, la présentation et les captures d'écran sont dans les dossiers
voisins du projet : `../report/`, `../presentation/` et `../screenshots/`.
