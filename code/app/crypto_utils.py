"""
Primitives cryptographiques du lab.

Un seul module pour tout ce que les deux serveurs partagent :
  - PKCS#7 pad / unpad,
  - AES-128-CBC chiffrement / déchiffrement (le serveur vulnerable),
  - AES-256-GCM chiffrement / déchiffrement (le serveur corrige, AEAD).

On s'appuie sur `cryptography`. Rien ici n'est "offensif" : c'est la brique
normale d'une application. La faille du serveur vulnerable ne vient pas de ce
code mais de la facon dont le serveur *reagit* a un padding invalide (voir
server_vuln.py).
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_SIZE = 16  # AES : bloc de 16 octets


# --------------------------------------------------------------------------- #
#  PKCS#7                                                                      #
# --------------------------------------------------------------------------- #
class BadPadding(Exception):
    """Levee quand le remplissage PKCS#7 est invalide. C'est exactement cette
    distinction (padding valide / invalide) qui, rendue observable, devient
    l'oracle."""


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Ajoute un remplissage PKCS#7.

    On complete toujours : si la donnee fait deja un multiple de la taille de
    bloc, on ajoute un bloc entier de valeur 0x10. Chaque octet de
    remplissage vaut le nombre d'octets ajoutes.
    """
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Retire le remplissage PKCS#7 et le valide strictement.

    Verifie que la longueur est coherente, que le dernier octet est dans
    1..block_size, et que les `pad_len` derniers octets valent tous `pad_len`.
    Sinon -> BadPadding. C'est la verification qu'un attaquant cherche a
    sonder.
    """
    if not data or len(data) % block_size != 0:
        raise BadPadding("longueur invalide")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise BadPadding("octet de remplissage hors bornes")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise BadPadding("octets de remplissage incoherents")
    return data[:-pad_len]


# --------------------------------------------------------------------------- #
#  AES-128-CBC  (serveur vulnerable)                                           #
# --------------------------------------------------------------------------- #
def cbc_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Chiffre en AES-CBC avec un IV aleatoire. Renvoie IV || ciphertext.

    Le plaintext est d'abord complete en PKCS#7. L'IV (16 octets) est prefixe
    au chiffre, comme on le fait couramment dans un cookie.
    """
    iv = os.urandom(BLOCK_SIZE)
    padded = pkcs7_pad(plaintext)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    ct = enc.update(padded) + enc.finalize()
    return iv + ct


def cbc_decrypt(key: bytes, blob: bytes) -> bytes:
    """Dechiffre IV || ciphertext en AES-CBC et retire le remplissage.

    Peut lever BadPadding : c'est volontaire, le serveur vulnerable s'en sert
    pour fabriquer sa reponse distinctive.
    """
    if len(blob) < 2 * BLOCK_SIZE or len(blob) % BLOCK_SIZE != 0:
        raise BadPadding("taille de message invalide")
    iv, ct = blob[:BLOCK_SIZE], blob[BLOCK_SIZE:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    return pkcs7_unpad(padded)


# --------------------------------------------------------------------------- #
#  AES-256-GCM  (serveur corrige, AEAD)                                        #
# --------------------------------------------------------------------------- #
class BadTag(Exception):
    """Levee quand le tag d'authentification GCM ne correspond pas. Au
    contraire du padding CBC, cette verification a lieu AVANT tout
    dechiffrement exploitable et ne fuit aucune information sur le clair."""


def gcm_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Chiffre en AES-GCM. Renvoie nonce(12) || ciphertext || tag(16).

    GCM est un mode authentifie (AEAD) : il n'y a pas de remplissage, et le
    tag garantit l'integrite. Toute modification du chiffre fait echouer la
    verification.
    """
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    enc = cipher.encryptor()
    ct = enc.update(plaintext) + enc.finalize()
    return nonce + ct + enc.tag


def gcm_decrypt(key: bytes, blob: bytes) -> bytes:
    """Dechiffre nonce || ciphertext || tag en AES-GCM.

    Verifie le tag en premier. En cas d'echec -> BadTag, avec une reponse
    serveur generique et identique quelle que soit la modification.
    """
    if len(blob) < 12 + 16:
        raise BadTag("taille de message invalide")
    nonce, ct, tag = blob[:12], blob[12:-16], blob[-16:]
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
    dec = cipher.decryptor()
    try:
        return dec.update(ct) + dec.finalize()
    except Exception as exc:  # InvalidTag et consorts
        raise BadTag("tag d'authentification invalide") from exc
