"""
Demonstration de bout en bout, sans intervention.

  1. demarre le serveur vulnerable (AES-CBC),
  2. s'y connecte pour obtenir un cookie role=user,
  3. lance l'attaque par oracle de padding : dechiffrement + forge admin,
  4. demarre le serveur corrige (AES-GCM),
  5. relance la meme attaque contre lui et montre qu'elle ne progresse pas.

Un seul point d'entree, pour `make demo`. Multiplateforme (Windows/Linux).
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
VULN_URL = "http://127.0.0.1:5000"
FIXED_URL = "http://127.0.0.1:5001"


def wait_up(url: str, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            requests.get(url, timeout=1)
            return True
        except requests.RequestException:
            time.sleep(0.3)
    return False


def start_server(script: str, url: str) -> subprocess.Popen:
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    proc = subprocess.Popen(
        [PY, os.path.join(HERE, "app", script)],
        cwd=os.path.join(HERE, "app"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if not wait_up(url):
        proc.terminate()
        raise SystemExit(f"[demo] le serveur {script} n'a pas demarre")
    return proc


def banner(txt: str) -> None:
    print("\n" + "#" * 70, flush=True)
    print("#  " + txt, flush=True)
    print("#" * 70, flush=True)


def run_attack(url: str) -> int:
    """Lance l'attaque live (login + oracle) et renvoie son code retour."""
    cmd = [PY, os.path.join(HERE, "attack", "padding_oracle.py"),
           "--url", url, "--login", "guest"]
    return subprocess.call(cmd)


def main() -> None:
    # Sortie ligne par ligne pour que les bandeaux s'intercalent avec la
    # sortie des sous-processus, dans l'ordre (utile a l'ecran et en capture).
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass

    banner("1/2  SERVEUR VULNERABLE (AES-128-CBC) -- l'attaque doit REUSSIR")
    vuln = start_server("server_vuln.py", VULN_URL)
    try:
        rc_vuln = run_attack(VULN_URL)
    finally:
        vuln.terminate()
        vuln.wait()

    banner("2/2  SERVEUR CORRIGE (AES-256-GCM) -- l'attaque doit ECHOUER")
    fixed = start_server("server_fixed.py", FIXED_URL)
    try:
        # Contre GCM, l'oracle renvoie toujours "invalide" : l'attaque va
        # tenter 256 essais sur le premier octet, n'en valider aucun, et
        # s'arreter d'elle-meme. On la lance avec une limite de patience.
        rc_fixed = run_attack(FIXED_URL)
    finally:
        fixed.terminate()
        fixed.wait()

    banner("BILAN")
    print(f"  serveur CBC (vulnerable) : attaque "
          f"{'REUSSIE (admin)' if rc_vuln == 0 else 'echouee'} "
          f"[code {rc_vuln}]")
    print(f"  serveur GCM (corrige)    : attaque "
          f"{'REUSSIE (!!)' if rc_fixed == 0 else 'MISE EN ECHEC'} "
          f"[code {rc_fixed}]")
    print()
    if rc_vuln == 0 and rc_fixed != 0:
        print("  => Demonstration conforme : l'oracle casse CBC, AEAD le neutralise.")
        sys.exit(0)
    print("  => Resultat inattendu, voir la sortie ci-dessus.")
    sys.exit(1)


if __name__ == "__main__":
    main()
