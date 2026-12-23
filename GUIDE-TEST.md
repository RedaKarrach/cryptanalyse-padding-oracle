# Guide de test — Padding Oracle sur AES-CBC (NoteBox)

> Ce fichier est destiné à un assistant IA (ou à un lecteur) qui reçoit ce
> dépôt et doit expliquer **comment tester et démontrer le projet en direct**.
> Toutes les commandes ci-dessous sont à copier-coller. Lab **local uniquement**.

---

## 1. Ce qu'est le projet

NoteBox est une petite application web (Flask) qui range l'identité de
l'utilisateur dans un **cookie chiffré côté client** :

```
session = base64( IV ‖ AES-CBC("user=<nom>&role=user") )
```

- Le **serveur vulnérable** (`AES-128-CBC`, port 5000) répond différemment selon
  que le remplissage PKCS#7 est valide (HTTP 200) ou non (HTTP 403). Cette
  différence est un **oracle de padding** : elle permet, **sans la clé**, de
  déchiffrer le cookie puis d'en **forger un** avec `role=admin`.
- Le **serveur corrigé** (`AES-256-GCM`, port 5001) authentifie le message
  (AEAD) : toute altération donne la **même** réponse → plus d'oracle, l'attaque
  échoue.

Arborescence utile :

```
code/                    tout le code exécutable
  app/server_vuln.py     serveur vulnérable  (AES-128-CBC)  :5000
  app/server_fixed.py    serveur corrigé     (AES-256-GCM)  :5001
  attack/padding_oracle.py   l'attaque (déchiffrement + forge)
  demo.py                scénario complet automatique
  Makefile               raccourcis
presentation/            deck HTML + PPTX
report/                  rapport LaTeX + PDF
```

---

## 2. Prérequis

- **Python 3.11 ou plus** (`python --version`).
- Accès réseau local (les serveurs tournent sur 127.0.0.1).

---

## 3. Installation (une fois)

Toutes les commandes se lancent **depuis le dossier `code/`**.

```bash
cd code
python -m venv .venv
```

Activer l'environnement :

```powershell
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
```

```bash
# macOS / Linux
source .venv/bin/activate
```

Installer les dépendances (Flask, cryptography, requests) :

```bash
pip install -r requirements.txt
```

> Si `make` est disponible : `make install` fait la même chose.

---

## 4. Le plus simple : la démonstration automatique

Un seul point d'entrée, aucun réglage. Il démarre le serveur vulnérable, lance
l'attaque (déchiffrement + forge admin), puis démarre le serveur corrigé et
rejoue la même attaque pour montrer qu'elle échoue.

```bash
python demo.py
```

Résultat attendu, en fin d'exécution :

```
serveur CBC (vulnerable) : attaque REUSSIE (admin)
serveur GCM (corrige)    : attaque MISE EN ECHEC
```

> Le nombre total de requêtes à l'oracle (de l'ordre de quelques milliers)
> s'affiche à l'écran et **varie d'une exécution à l'autre** : c'est normal.

Équivalent avec make : `make demo`.

---

## 5. Tester l'interface en direct (navigateur)

Démarrer le serveur vulnérable :

```bash
python app/server_vuln.py
```

Puis ouvrir **http://127.0.0.1:5000** dans un navigateur :

1. Page de connexion → entrer un nom (par ex. `guest`) → **Se connecter**.
2. Espace membre : les notes, et un panneau **Session** qui montre le cookie et
   son contenu déchiffré `user=guest&role=user`.
3. L'espace **administrateur** est verrouillé (rôle `user`).

Arrêter le serveur : `Ctrl + C` dans son terminal.

---

## 6. Lancer l'attaque manuellement (deux terminaux)

**Terminal 1** — le serveur vulnérable :

```bash
python app/server_vuln.py
```

**Terminal 2** — l'attaque contre lui :

```bash
python attack/padding_oracle.py --url http://127.0.0.1:5000 --login guest
```

Elle déchiffre le cookie octet par octet, forge un cookie `role=admin`, puis
vérifie que la page protégée répond **HTTP 200** (panneau admin servi).

Équivalent make (serveur déjà lancé à côté) : `make attack`.

---

## 7. Voir le panneau admin **en direct** dans le navigateur

Le serveur ne crée que des cookies `role=user`. Pour afficher le panneau admin,
il faut **forger** un cookie avec l'attaque, puis l'injecter dans le navigateur.

Avec le serveur vulnérable lancé (`python app/server_vuln.py`), créer un fichier
`code/forge_admin.py` :

```python
import sys, base64
sys.path.insert(0, "attack")
from padding_oracle import Oracle, forge, pkcs7_pad

o = Oracle("http://127.0.0.1:5000")
blob = forge(o, pkcs7_pad(b"user=admin&role=admin"), verbose=False)
print(base64.urlsafe_b64encode(blob).decode())
```

Le lancer (depuis `code/`) pour obtenir la valeur du cookie :

```bash
python forge_admin.py
```

Puis, dans le navigateur sur http://127.0.0.1:5000, ouvrir la console
(**F12 → Console**) et coller (en remplaçant `<VALEUR>` par la sortie ci-dessus) :

```js
document.cookie = "session=<VALEUR>; path=/"; location.reload();
```

La page devient le **panneau d'administration** : le serveur a déchiffré
`user=admin&role=admin` à partir d'un cookie forgé sans la clé.

---

## 8. La contre-épreuve : le serveur corrigé (AES-GCM)

**Terminal 1** — le serveur corrigé :

```bash
python app/server_fixed.py
```

**Terminal 2** — la même attaque, qui doit **échouer** :

```bash
python attack/padding_oracle.py --url http://127.0.0.1:5001 --login guest
```

Sortie attendue : l'attaque s'arrête dès le premier octet (« oracle muet »),
aucun octet récupéré. C'est le comportement attendu face à un mode authentifié.

Équivalent make : `make fixed` (lance le serveur corrigé sur :5001).

---

## 9. Vérifier la logique sans serveur (self-test)

```bash
python attack/padding_oracle.py --self-test
```

Équivalent make : `make selftest`.

---

## 10. Raccourcis `make` (si disponible)

```
make install   installe les dépendances
make vuln      lance le serveur vulnérable   (:5000)
make fixed     lance le serveur corrigé      (:5001)
make attack    attaque le serveur vulnérable déjà lancé
make demo      scénario complet de bout en bout  (recommandé)
make selftest  vérifie la logique sans serveur
```

---

## 11. Reconstruire la présentation et le rapport (optionnel)

- **Présentation (deck)** : ouvrir directement `presentation/padding-oracle-deck.html`
  dans un navigateur. `F` = plein écran, `N` = notes de l'orateur,
  flèches / clic = avancer, clic droit = reculer. (Version PowerPoint :
  `presentation/padding-oracle-soutenance.pptx`.)
- **Rapport** : le PDF prêt est `report/Rapport-Padding-Oracle-AES-CBC.pdf`.
  Pour le recompiler il faut une distribution LaTeX avec **xelatex** :

  ```bash
  cd report/latex
  xelatex -interaction=nonstopmode main.tex
  xelatex -interaction=nonstopmode main.tex
  ```

  (ou `./build.ps1` sous Windows).

---

## 12. Rappel de sécurité

Ce dépôt est un **lab académique local**. Le serveur vulnérable expose
volontairement un oracle de padding : ne jamais le déployer ni l'exposer sur un
réseau. Les comptes, notes et cookies sont fictifs.
