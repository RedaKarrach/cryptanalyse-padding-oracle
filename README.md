# Projet cryptanalyse — Oracle de padding sur AES-CBC

Travail du module *Protocoles de sécurité et cryptanalyse* (EMSI, 5CIRG).

Le projet montre, de bout en bout, une attaque par **oracle de padding** contre
une application qui chiffre son cookie de session en **AES-128-CBC** : on
déchiffre le cookie puis on en forge un qui donne le rôle `admin`, sans jamais
connaître la clé. On rejoue ensuite la même attaque contre la même application
passée en **AES-256-GCM**, et elle ne marche plus.

Tout tourne en local ; rien n'est envoyé sur le réseau.

## Contenu du dossier

```
cryptanalysis project/
  code/            le lab exécutable (serveurs, attaque, démonstration)
  report/          le rapport
    Rapport-Padding-Oracle-AES-CBC.pdf
    latex/         les sources LaTeX du rapport
  presentation/    la présentation de soutenance
    padding-oracle-deck.html      version animée (à ouvrir dans un navigateur)
    padding-oracle-soutenance.pptx version PowerPoint
  screenshots/     les captures d'écran du projet
  README.md        ce fichier
```

## Démarrage rapide

Le code et sa documentation détaillée sont dans [`code/`](code/). En résumé :

```bash
cd code
python -m pip install -r requirements.txt
make demo
```

`make demo` démarre le serveur vulnérable, lance l'attaque complète (déchiffrement
du cookie puis forge d'un cookie administrateur), puis démarre le serveur corrigé
et rejoue la même attaque contre lui pour montrer qu'elle est bloquée.

Voir [`code/README.md`](code/README.md) pour toutes les commandes (`make vuln`,
`make attack`, `make fixed`, `make selftest`).

## La présentation

- `presentation/padding-oracle-deck.html` — la version animée, qui se révèle au
  clic. Ouvrir le fichier dans un navigateur, puis flèches ou clic pour avancer,
  `F` pour le plein écran, `N` pour les notes de l'orateur. Le fichier est
  autonome (polices et images intégrées) ; aucune connexion n'est nécessaire.
- `presentation/padding-oracle-soutenance.pptx` — la version PowerPoint, pour
  l'ouvrir dans PowerPoint ou LibreOffice Impress.

## Le rapport

- `report/Rapport-Padding-Oracle-AES-CBC.pdf` — le rapport compilé.
- `report/latex/` — les sources. Pour recompiler :

```bash
cd report/latex
xelatex main.tex
xelatex main.tex
```

(Deux passes pour la table des matières et les références. `xelatex` est requis
pour la police de la page de garde.)
