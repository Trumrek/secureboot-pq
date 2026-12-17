# SecureBoot-PQ

Chaîne de mise à jour de firmware signée, prête pour le post-quantique.
Projet 3 du cours *Cryptographie avancée*, Master CDSI, INSA Hauts-de-France.

Un outil de signature côté constructeur et un chargeur côté objet (simulé en Python)
qui accepte ou refuse une image. Signatures Ed25519, ML-DSA-44, ML-DSA-65 et LMS ;
double signature obligatoire ; anti-retour par compteur monotone ; racine hors ligne
qui certifie des clés de signature révocables.

## Installation

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Testé avec Python 3.13, cryptography 50, dilithium-py 1.5, pyhsslms 2.0.

## Lancer

| Commande | Ce que ça fait |
|---|---|
| `pytest` | 61 tests : toutes les étapes du socle, l'attaque, la PKI, les extensions |
| `python attacks/rollback_attack.py` | Attaque de retour arrière : réussie sur la chaîne naïve, échouée sur la corrigée |
| `python attacks/key_leak.py` | Fuite de clé : révocation, rotation, tentatives de contournement |
| `python benchmarks/bench.py` | Mesures (≈ 75 s) → `benchmarks/results/` et `docs/figures/` (`--quick` pour un essai rapide) |
| `./demo.sh` | Démonstration complète en ligne de commande, pour la soutenance |

### Ligne de commande

```bash
# Constructeur
python -m secureboot_pq root-init --out root.json --pub root_pub.json      # racine HORS LIGNE
python -m secureboot_pq keygen --root root.json --alg ed25519 --out k_ed.json
python -m secureboot_pq keygen --root root.json --alg mldsa65 --out k_ml.json
python -m secureboot_pq sign --key k_ed.json --key k_ml.json --version 2 --in fw.bin --out fw.sbpq
python -m secureboot_pq inspect fw.sbpq
python -m secureboot_pq revoke --root root.json --number 1 --key-id <id> --out crl.bin

# Objet simulé
python -m secureboot_pq device-init --root-pub root_pub.json --device dev.json --policy ed25519,mldsa65
python -m secureboot_pq install --device dev.json fw.sbpq
python -m secureboot_pq apply-crl --device dev.json crl.bin
python -m secureboot_pq status --device dev.json
```

## Organisation

```
secureboot_pq/
  algorithms.py   Ed25519, ML-DSA-44/65, LMS derrière une interface commune (bit = algorithme)
  formats.py      En-tête 48 o, bloc de signatures, certificat de clé, CRL, image ; lecture bornée
  vendor.py       Racine hors ligne, clés de signature certifiées, outil de signature
  device.py       Chargeur : vérifications ordonnées, stockage monotone, CRL
  naive.py        Chaîne volontairement vulnérable (signature du contenu seul)
  fleet.py        Extension : parc de 1000 objets, fuite, révocation, rotation
  cli.py          Ligne de commande
attacks/          Scripts d'attaque, journaux dans docs/logs/
benchmarks/       Mesures, résultats CSV/JSON
tests/            pytest, un fichier par étape du socle (test_1_… à test_6_…)
docs/figures/     Graphiques du rapport
```

## Format d'image

```
en-tête (48 o) : magic "SBPQ" | fmt u8 | algs u8 | device_class u16 | version u32 | size u32 | sha256 (32)
contenu        : size octets
certificats    : u8 n, puis (u32 longueur, certificat)*
signatures     : u8 n, puis (alg u8, key_id 8 o, longueur u16, signature)*
```

Message signé : `"SBPQ-IMAGE-v1\0" || en-tête`. L'en-tête contient le SHA-256 du contenu,
donc une seule signature authentifie la version, la classe d'objet, les algorithmes
et le contenu.

## Correspondance avec le sujet

| Exigence | Où |
|---|---|
| 1. Format d'image | `formats.py`, `tests/test_1_format.py` |
| 2. Ed25519, ML-DSA-44, ML-DSA-65 | `algorithms.py`, `tests/test_2_signatures.py` |
| 3. Anti-retour monotone | `device.py` (`MonotonicStorage`), `tests/test_3_antirollback.py` |
| 4. Double signature, les deux exigées | `device.py` (`Bootloader.verify`), `tests/test_4_dual_policy.py` |
| 5. Budget 64 Ko RAM / 256 Ko flash | `benchmarks/bench.py`, `benchmarks/results/budget_mcu.csv` |
| Attaque : retour par le champ version | `naive.py`, `attacks/rollback_attack.py` |
| Fuite de clé : racine hors ligne + révocation | `vendor.py`, `attacks/key_leak.py`, `tests/test_5_pki_revocation.py` |
| Extension LMS (RFC 8554) | `algorithms.py`, `tests/test_6_extensions.py` |
| Extension parc de 1000 objets | `fleet.py`, `benchmarks/bench.py` |

## Avertissement

Projet pédagogique. Les clés privées sont stockées en JSON en clair : en production,
la racine vit dans un HSM déconnecté et les clés de signature dans un HSM en ligne.
ML-DSA et LMS sont ici en Python pur : leurs temps ne représentent pas un microcontrôleur.
