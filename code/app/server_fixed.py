"""
Serveur CORRIGE : AES-256-GCM (AEAD). Memes pages, pas d'oracle.

Meme application NoteBox, meme forme de cookie :

    session = base64( nonce || AES-256-GCM( "user=<nom>&role=user" ) || tag )

Difference : GCM est un mode authentifie (AEAD). Avant tout dechiffrement
exploitable, il verifie un tag d'integrite. Si le chiffre a ete modifie d'un
seul bit -- que ce soit dans la zone qui serait le "padding" en CBC ou
ailleurs -- la verification echoue de la meme facon. Il n'y a d'ailleurs plus
de remplissage a sonder.

Resultat : la reponse est IDENTIQUE quelle que soit la modification
(HTTP 400 generique), donc il n'y a plus d'oracle. L'attaque de
padding_oracle.py ne progresse pas contre ce serveur.
"""

from __future__ import annotations

import base64
import os

from flask import (Flask, jsonify, make_response, redirect, render_template,
                   request, url_for)

from crypto_utils import BadTag, gcm_decrypt, gcm_encrypt

app = Flask(__name__)

# Cle AES-256 fixe pour la duree du processus.
KEY = os.urandom(32)

MODE_LABEL = "AES-256-GCM"
MODE_CLASS = "fixed"


@app.context_processor
def inject_mode():
    return {"mode_label": MODE_LABEL, "mode_class": MODE_CLASS}


def make_cookie(username: str) -> str:
    plaintext = f"user={username}&role=user".encode()
    blob = gcm_encrypt(KEY, plaintext)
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
    """Page protegee : verifie le tag, puis dechiffre.

    Toute alteration du chiffre -> BadTag -> la MEME reponse 400 generique.
    Aucune information ne fuit : pas d'oracle.
    """
    cookie = request.cookies.get("session") or request.args.get("session")
    if not cookie:
        return render_template("login.html"), 200

    try:
        blob = base64.urlsafe_b64decode(cookie)
        plaintext = gcm_decrypt(KEY, blob)
    except BadTag:
        return render_template("error_generic.html"), 400
    except Exception:
        # base64 casse / taille : meme message generique, pas de distinction.
        return render_template("error_generic.html"), 400

    text = plaintext.decode(errors="replace")
    username, role = parse_identity(text)
    page = "admin.html" if role == "admin" else "home.html"
    return render_template(page, username=username, role=role,
                           decrypted=text, cookie=cookie), 200


if __name__ == "__main__":
    print("[server_fixed] AES-256-GCM (AEAD), pas d'oracle de padding")
    print("[server_fixed] http://127.0.0.1:5001  (POST /login, GET /)")
    app.run(host="127.0.0.1", port=5001, debug=False)
