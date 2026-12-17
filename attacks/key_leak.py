"""Étude : fuite d'une clé de signature, et réponse par racine hors ligne + révocation.

Déroulé
-------
A. Sans hiérarchie (clé de signature gravée dans l'objet) : la clé fuit,
   l'attaquant signe un firmware malveillant, accepté. Aucun remède à
   distance : il faudrait reflasher chaque objet en usine.
B. Avec hiérarchie : la racine hors ligne certifie la clé de signature.
   1. La clé ML-DSA fuit -> l'attaquant signe un firmware malveillant v5 :
      il est accepté tant que la révocation n'est pas arrivée (fenêtre
      d'exposition, mesurée dans la simulation de parc).
   2. Le constructeur publie la CRL n°1 (signée par la racine) et certifie
      une nouvelle clé. L'image malveillante est désormais refusée.
   3. L'attaquant tente : une CRL forgée vide, le rejeu d'une ancienne CRL,
      un certificat auto-signé pour sa propre clé. Tout est refusé.

Usage : python attacks/key_leak.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secureboot_pq import (  # noqa: E402
    Alg, Bootloader, KeyPair, RootAuthority, SecureBootError, SigningKey, build_image,
)
from secureboot_pq.formats import CRL, KeyCert  # noqa: E402
from secureboot_pq.naive import NaiveBootloader, naive_sign  # noqa: E402
from secureboot_pq.algorithms import scheme  # noqa: E402

MALWARE = b"MALWARE: exfiltrate data to attacker.example" + bytes(100)
POLICY = Alg.ED25519 | Alg.MLDSA65


def attempt(label, fn) -> bool:
    try:
        fn()
        print(f"    [ACCEPTÉ] {label}")
        return True
    except SecureBootError as e:
        print(f"    [REFUSÉ ] {label} -> {type(e).__name__}: {e}")
        return False


def scenario_flat():
    print("=== A. Clé de signature unique gravée dans l'objet ===")
    pk, sk = scheme(Alg.ED25519).keygen()
    dev = NaiveBootloader(pk)
    dev.install(naive_sign(b"FW v1" + bytes(50), 1, sk))
    leaked_sk = sk  # la clé fuit
    attempt("firmware malveillant signé avec la clé volée",
            lambda: dev.install(naive_sign(MALWARE, 50, leaked_sk)))
    print("    -> aucun moyen de révoquer la clé à distance : parc compromis durablement\n")


def scenario_hierarchy():
    print("=== B. Racine hors ligne + clés de signature révocables ===")
    root = RootAuthority.generate()
    ed = SigningKey.create(root, Alg.ED25519)
    ml = SigningKey.create(root, Alg.MLDSA65)
    dev = Bootloader(root.public_keys(), POLICY)
    dev.install(build_image(b"FW v4" + bytes(50), 4, [ed, ml]).pack())
    print(f"    objet en v{dev.running_version}")

    # Pire cas : les deux clés de signature en ligne fuient (même serveur).
    leaked = [ed, ml]
    evil = build_image(MALWARE, 5, leaked).pack()
    print("  1. Fuite des clés de signature, révocation pas encore reçue :")
    attempt("firmware malveillant v5", lambda: Bootloader(
        root.public_keys(), POLICY).install(evil))

    print("  2. Le constructeur révoque et fait une rotation :")
    crl1 = root.issue_crl(1, [ed.cert.key_id, ml.cert.key_id]).pack()
    attempt("application de la CRL n°1", lambda: dev.apply_crl(crl1))
    attempt("firmware malveillant v5 après révocation", lambda: dev.install(evil))
    ed2, ml2 = SigningKey.create(root, Alg.ED25519), SigningKey.create(root, Alg.MLDSA65)
    attempt("firmware légitime v6 signé par les nouvelles clés",
            lambda: dev.install(build_image(b"FW v6" + bytes(50), 6, [ed2, ml2]).pack()))

    print("  3. Contre-attaques de l'attaquant (sans la racine) :")
    fake = CRL(2, [])
    fake.root_sigs.sigs = []
    attempt("CRL n°2 vide non signée", lambda: dev.apply_crl(fake.pack()))
    attempt("rejeu de la CRL n°1", lambda: dev.apply_crl(crl1))
    own_ed, own_ml = KeyPair.generate(Alg.ED25519), KeyPair.generate(Alg.MLDSA65)
    rogue = RootAuthority([KeyPair.generate(Alg.ED25519), KeyPair.generate(Alg.MLDSA65)])
    forged_ed = SigningKey(own_ed, rogue.certify(own_ed))
    forged_ml = SigningKey(own_ml, rogue.certify(own_ml))
    attempt("certificats émis par une fausse racine",
            lambda: dev.install(build_image(MALWARE, 7, [forged_ed, forged_ml]).pack()))
    print(f"    objet en v{dev.running_version}, CRL n°{dev.storage.crl_number}\n")


if __name__ == "__main__":
    scenario_flat()
    scenario_hierarchy()
