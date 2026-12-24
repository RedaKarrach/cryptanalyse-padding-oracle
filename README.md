# Padding Oracle attack on AES-CBC

An end-to-end demonstration of a **padding oracle** attack against an application
that encrypts its session cookie with **AES-128-CBC**: the cookie is decrypted
and then a new one is forged that grants the `admin` role, without ever knowing
the key. The same attack is then replayed against the same application switched
to **AES-256-GCM**, where it no longer works.

Everything runs locally; nothing is sent over the network.

## The attack in one picture

A forged cookie — minted without the key — turns a normal member into an
administrator. The server decrypts `user=admin&role=admin` and serves the admin
panel:

![Admin panel reached with a forged cookie](screenshots/03_admin.png)

## What's in here

```
.
  code/            the runnable lab (servers, attack, demonstration)
  presentation/    the slide deck
    padding-oracle-deck.html       animated version (open in a browser)
    padding-oracle-soutenance.pptx PowerPoint version
  screenshots/     screenshots of the app
  GUIDE-TEST.md    step-by-step: how to run, test and demo the project
  README.md        this file
```

## Quick start

The code and its detailed documentation live in [`code/`](code/). In short:

```bash
cd code
python -m pip install -r requirements.txt
make demo
```

`make demo` starts the vulnerable server, runs the full attack (decrypting the
cookie, then forging an admin cookie), then starts the fixed server and replays
the same attack against it to show that it is blocked.

See [`code/README.md`](code/README.md) for every command (`make vuln`,
`make attack`, `make fixed`, `make selftest`), and [`GUIDE-TEST.md`](GUIDE-TEST.md)
for a guided walkthrough, including how to reproduce the admin panel above live in
a browser.

## The slide deck

- `presentation/padding-oracle-deck.html` — the animated version, revealed click
  by click. Open the file in a browser, then arrows or click to advance, `F` for
  fullscreen, `N` for speaker notes. The file is self-contained (fonts and images
  embedded); no connection is needed.
- `presentation/padding-oracle-soutenance.pptx` — the PowerPoint version, for
  PowerPoint or LibreOffice Impress.

## Security note

This is a **local lab**. The vulnerable server leaks information by design — never
deploy it or expose it beyond `127.0.0.1`. The accounts, notes and cookies are
fictional.
