# Padding Oracle attack on AES-CBC

A small, self-contained lab that takes over a web app's session **without ever
knowing the encryption key**. The app stores who you are in a cookie encrypted
with AES-128-CBC. A *padding oracle* lets an attacker decrypt that cookie and
forge a new one that reads `role=admin`. Switch the same app to AES-256-GCM and
the exact same attack stops working.

Everything runs on `127.0.0.1`. Nothing leaves the machine.

## The attack in one picture

A cookie forged without the key turns an ordinary member into an administrator —
the server decrypts `user=admin&role=admin` and hands over the admin panel:

![Admin panel reached with a forged cookie](screenshots/03_admin.png)

## How it works

The session cookie is:

```
session = base64( IV ‖ AES-CBC("user=<name>&role=user") )
```

The vulnerable server answers **200** when the PKCS#7 padding is valid and
**403** when it isn't. That single difference is the oracle. From it the attack:

1. **decrypts** the cookie one byte at a time — about 128 guesses per byte, never
   a key search;
2. **forges** a cookie that decrypts to `user=admin&role=admin`, by controlling
   the block that precedes the one being decrypted;
3. **confirms** the forged cookie opens the admin panel.

A full run takes a few thousand requests to the oracle (the exact count varies
from run to run), not the `2^128` of brute force.

## Why AES-GCM closes it

AES-GCM is an **authenticated** mode (AEAD). It verifies an integrity tag
*before* any usable decryption, so every tampered cookie gets the same `400` and
there is no padding step left to probe. The attack can no longer tell a good
cookie from a bad one and makes no progress — the same reason TLS 1.3 dropped the
CBC cipher suites.

## Quick start

```bash
git clone https://github.com/RedaKarrach/cryptanalyse-padding-oracle
cd cryptanalyse-padding-oracle/code
python -m pip install -r requirements.txt   # Python 3.11+
make demo
```

`make demo` starts the vulnerable server, runs the full attack (decrypt the
cookie, then forge an admin cookie), then starts the fixed server and replays the
same attack against it to show it is blocked.

No `make`? The commands behind it are in [`code/README.md`](code/README.md)
(`python app/server_vuln.py`, `python attack/padding_oracle.py …`).

## Try it live

[`GUIDE-TEST.md`](GUIDE-TEST.md) is a step-by-step walkthrough: run the servers,
browse the app, launch the attack by hand, and reproduce the admin panel above
live in a browser.

## Layout

```
.
  code/            the runnable lab
    app/           vulnerable (AES-128-CBC) and fixed (AES-256-GCM) servers
    attack/        the padding oracle: decryption + forge
    demo.py        full end-to-end scenario
  presentation/    slide deck (HTML + PowerPoint)
  screenshots/     screenshots of the app
  GUIDE-TEST.md    how to run, test and demo it
```

## Slide deck

`presentation/padding-oracle-deck.html` is an animated, self-contained deck —
open it in a browser, arrows or click to advance, `F` for fullscreen, `N` for
speaker notes. A PowerPoint version sits next to it.

## Security note

This is a **local lab**. The vulnerable server leaks information by design —
never deploy it or expose it beyond `127.0.0.1`. The accounts, notes and cookies
are fictional.
