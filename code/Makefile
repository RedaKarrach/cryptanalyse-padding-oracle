# Padding oracle lab -- raccourcis.
# PYTHON peut etre surcharge : make demo PYTHON=py

PYTHON ?= python

.PHONY: help install vuln fixed attack demo selftest clean

help:
	@echo "Cibles disponibles :"
	@echo "  make install   installe les dependances (requirements.txt)"
	@echo "  make vuln      lance le serveur vulnerable (AES-CBC) sur :5000"
	@echo "  make fixed     lance le serveur corrige (AES-GCM) sur :5001"
	@echo "  make attack    attaque le serveur vulnerable deja lance (:5000)"
	@echo "  make demo      scenario complet, de bout en bout (recommande)"
	@echo "  make selftest  verifie la logique de l'attaque sans serveur"

install:
	$(PYTHON) -m pip install -r requirements.txt

vuln:
	$(PYTHON) app/server_vuln.py

fixed:
	$(PYTHON) app/server_fixed.py

# Suppose un serveur vulnerable deja lance dans un autre terminal (make vuln).
attack:
	$(PYTHON) attack/padding_oracle.py --url http://127.0.0.1:5000 --login guest

demo:
	$(PYTHON) demo.py

selftest:
	$(PYTHON) attack/padding_oracle.py --self-test

clean:
	rm -rf app/__pycache__ attack/__pycache__
