"""
Serveur VULNERABLE : AES-128-CBC, cookie de session, oracle de padding.

NoteBox est une petite application fictive. Elle met l'identite de
l'utilisateur dans un cookie chiffre cote client :

    session = base64( IV || AES-CBC( "user=<nom>&role=user" ) )

La cle est tiree une fois par processus (elle n'est jamais envoyee au client).

LA FAILLE : quand GET / dechiffre le cookie, il distingue deux cas et le
rend observable dans la reponse HTTP :
    - padding PKCS#7 invalide  -> HTTP 403 (page "remplissage invalide")
    - padding valide           -> HTTP 200 (espace membre, ou panneau admin)
Cette difference de reponse EST l'oracle de padding. Un attaquant qui peut
envoyer des cookies forges et lire ces deux reponses peut dechiffrer puis
forger un cookie, sans jamais connaitre la cle.

Lab academique, local uniquement. Ne jamais exposer un tel serveur.
"""

from __future__ import annotations

import base64
import os

from flask import (Flask, jsonify, make_response, redirect, render_template,
                   request, url_for)

from crypto_utils import BadPadding, cbc_decrypt, cbc_encrypt

app = Flask(__name__)

# Cle AES-128 fixe pour la duree du processus. Inconnue de l'attaquant.
KEY = os.urandom(16)

MODE_LABEL = "AES-128-CBC"
MODE_CLASS = "vuln"


@app.context_processor
def inject_mode():
    return {"mode_label": MODE_LABEL, "mode_class": MODE_CLASS}


def make_cookie(username: str) -> str:
    plaintext = f"user={username}&role=user".encode()
    blob = cbc_encrypt(KEY, plaintext)
    return base64.urlsafe_b64encode(blob).decode()


def parse_identity(text: str):
    user, role = "?", "?"
    for part in text.split("&"):
        if part.startswith("user="):
            user = part[5:]
        elif part.startswith("role="):
            role = part[5:]
    return user, role


@app.post("/login")
def login():
    """Connexion : tout nom d'utilisateur est accepte, role=user.

    - requete JSON (script d'attaque / demo) -> renvoie le cookie en JSON ;
    - requete formulaire (navigateur)        -> pose le cookie et redirige.
    """
    if request.is_json:
        username = (request.json or {}).get("username", "guest")
        cookie = make_cookie(username)
        resp = make_response(jsonify({"session": cookie, "note": "role=user"}))
        resp.set_cookie("session", cookie)
        return resp

    username = request.form.get("username", "guest").strip() or "guest"
    resp = make_response(redirect(url_for("index")))
    resp.set_cookie("session", make_cookie(username))
    return resp


@app.get("/logout")
def logout():
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("session")
    return resp


@app.get("/")
def index():
    """Page protegee : lit le cookie, le dechiffre, verifie le padding.

    >>> C'EST ICI QUE SE TROUVE L'ORACLE <<<
    La reponse differe selon que le padding est valide ou non. C'est cette
    difference, et elle seule, qui permet l'attaque.
    """
    cookie = request.cookies.get("session") or request.args.get("session")
    if not cookie:
        return render_template("login.html"), 200

    try:
        blob = base64.urlsafe_b64decode(cookie)
        plaintext = cbc_decrypt(KEY, blob)
    except BadPadding:
        # --- branche "padding invalide" de l'oracle : HTTP 403 ---
        return render_template("error_padding.html"), 403
    except Exception:
        # base64 casse / taille invalide : erreur cliente generique.
        return render_template("error_padding.html"), 400

    # --- branche "padding valide" de l'oracle : HTTP 200 ---
    text = plaintext.decode(errors="replace")
    username, role = parse_identity(text)
    page = "admin.html" if role == "admin" else "home.html"
    return render_template(page, username=username, role=role,
                           decrypted=text, cookie=cookie), 200


if __name__ == "__main__":
    print("[server_vuln] AES-128-CBC, oracle de padding actif")
    print("[server_vuln] http://127.0.0.1:5000  (POST /login, GET /)")
    app.run(host="127.0.0.1", port=5000, debug=False)
