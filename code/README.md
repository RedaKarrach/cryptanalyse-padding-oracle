# Padding oracle on AES-CBC

A small application encrypts its session cookie with AES-128-CBC. Because of the
way the server responds to an invalid padding, an attacker can decrypt the cookie
and then forge one that grants the `admin` role, without ever knowing the key.
The same attack is then replayed against the same application switched to
AES-256-GCM, where it no longer works.

Everything runs locally. Nothing is sent over the network.

## Goal

- Understand what a padding oracle is and why it breaks AES-CBC.
- Exploit it to decrypt a cookie and escalate to administrator.
- See concretely why an authenticated mode (AEAD, here AES-GCM) closes the flaw.

## Requirements

- Python 3.11 or newer.
- The dependencies in `requirements.txt` (Flask, cryptography, requests).

Install:

```bash
python -m pip install -r requirements.txt
```

`make install` does the same.

## Run the vulnerable server

```bash
make vuln
```

It listens on `http://127.0.0.1:5000`. Two routes:

- `POST /login` with any username sets a `session` cookie equal to
  `base64( IV + AES-CBC("user=<name>&role=user") )`.
- `GET /` reads the cookie, decrypts it, checks the padding, and responds
  differently depending on the result:
  - invalid padding → `403 {"error":"bad padding"}`
  - valid padding → `200` with the decrypted text (and the admin panel if the
    role is `admin`).

That difference in response is the oracle.

## Run the attack

In another terminal, with the vulnerable server running:

```bash
make attack
```

The script first logs in (`/login`) to get a `role=user` cookie, then:

1. **decrypts** the cookie byte by byte, reading only the oracle's response;
2. **forges** a cookie that decrypts to `user=admin&role=admin`;
3. **verifies** that `GET /` returns the admin panel.

You can also target a specific cookie:

```bash
python attack/padding_oracle.py --url http://127.0.0.1:5000 --cookie <base64>
```

## Run the fixed version

```bash
make fixed      # AES-GCM server on http://127.0.0.1:5001
python attack/padding_oracle.py --url http://127.0.0.1:5001 --login guest
```

The attack stops immediately: no byte is recovered.

## Run everything at once

```bash
make demo
```

`demo.py` starts the vulnerable server, runs the full attack, then starts the
fixed server and replays the attack against it. A single summary table at the
end. This is the command to use for a demonstration.

To check only the attack logic, without a server:

```bash
make selftest
```

## What you observe

Against the CBC server, the attack decrypts the cookie and then reaches the admin
panel. It takes a few thousand requests to the oracle (on the order of 128 tries
per byte, not 2^128), not a brute-force key search. The request counter shown
makes this visible.

Against the GCM server, the response is the same (`400`) whatever the change to
the cookie. The attack can no longer tell a correct padding from an incorrect
one, so it makes no progress.

The reason: AES-GCM is an **authenticated mode (AEAD)**. It verifies an integrity
tag **before** any usable decryption. If a single bit of the ciphertext changes,
the tag no longer matches and the whole message is rejected, the same way every
time. There is also no longer a padding step to probe. This is one of the reasons
TLS 1.3 dropped the CBC suites and keeps only authenticated modes.

## Limits

- The lab is deliberately minimal: fixed key per process, one user at a time, no
  database. It exists to show the mechanism, not to be a real application.
- The servers must never be exposed outside `127.0.0.1`. The vulnerable server
  leaks information by construction.
- The attack assumes the oracle stays reachable and stable. A real application
  that rate-limits requests or returns the same error everywhere would make
  exploitation much slower, or impossible.

## Layout

This `code/` folder holds the runnable lab:

```
code/
  app/
    server_vuln.py    AES-128-CBC server, leaks the padding result
    server_fixed.py   same application in AES-256-GCM, no oracle
    crypto_utils.py   PKCS#7 pad/unpad, AES-CBC and AES-GCM
    templates/        HTML pages (login, member area, admin panel, errors)
    static/           stylesheet and fonts
  attack/
    padding_oracle.py the attack: decryption + forge
  demo.py             full end-to-end scenario
  evidence/           folder for your own screenshots
  requirements.txt
  Makefile
```

The slide deck and the screenshots are in the sibling folders:
`../presentation/` and `../screenshots/`.
