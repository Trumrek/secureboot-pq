"""Attaque : retour vers une version vulnérable (downgrade / rollback).

Scénario
--------
1. Le constructeur publie la v1 du firmware, qui contient une faille
   (ici : un mot de passe de debug codé en dur).
2. Il publie la v2 qui corrige la faille. L'objet installe la v2 ; son
   compteur monotone passe à 2 et devrait interdire tout retour à la v1.
3. L'attaquant a récupéré l'image v1 (publique : serveur de mises à jour,
   capture réseau, dump flash d'un autre objet). Il ne connaît AUCUNE clé.
4. Il réécrit le champ `version` de l'en-tête de v1 : 1 -> 99.

Contre le chargeur naïf (signature du contenu seul) : le contenu n'a pas
changé, donc le haché et la signature restent valides, et la version
annoncée (99) passe le contrôle anti-retour. La v1 vulnérable est installée,
et en prime le compteur monte à 99 : le constructeur ne peut plus livrer de
vraie mise à jour avant la v99 (déni de service sur le parc).

Contre le chargeur corrigé (signature de DOMAIN || en-tête, l'en-tête
contenant le haché du contenu) : la modification invalide la signature.

Usage : python attacks/rollback_attack.py
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secureboot_pq import (  # noqa: E402
    Alg, Bootloader, RootAuthority, SecureBootError, SigningKey, build_image,
)
from secureboot_pq.algorithms import scheme  # noqa: E402
from secureboot_pq.formats import Header  # noqa: E402
from secureboot_pq.naive import NaiveBootloader, naive_sign  # noqa: E402

FW_V1 = b"FIRMWARE v1\x00debug_password=admin123\x00" + bytes(200)  # vulnérable
FW_V2 = b"FIRMWARE v2\x00debug interface disabled\x00" + bytes(200)  # corrigé

# Position du champ version dans l'en-tête : magic(4) fmt(1) algs(1) class(2)
VERSION_OFFSET = 8


def forge_version(image: bytes, new_version: int) -> bytes:
    """Ce que fait l'attaquant : réécrire 4 octets, rien d'autre."""
    return image[:VERSION_OFFSET] + struct.pack(">I", new_version) + image[VERSION_OFFSET + 4:]


def log(msg: str = "") -> None:
    print(msg, flush=True)


def try_install(dev, raw: bytes, label: str) -> bool:
    try:
        dev.install(raw)
        log(f"    [ACCEPTÉ] {label}")
        return True
    except SecureBootError as e:
        log(f"    [REFUSÉ ] {label} -> {type(e).__name__}: {e}")
        return False


def run_naive() -> bool:
    log("=== 1. Chaîne NAÏVE : signature du contenu seulement ===")
    pk, sk = scheme(Alg.ED25519).keygen()
    v1, v2 = naive_sign(FW_V1, 1, sk), naive_sign(FW_V2, 2, sk)
    dev = NaiveBootloader(pk)

    try_install(dev, v1, "installation usine v1")
    try_install(dev, v2, "mise à jour légitime v2")
    log(f"    compteur monotone = {dev.storage.min_version}")
    try_install(dev, v1, "rejeu direct de v1 (version 1)")

    forged = forge_version(v1, 99)
    log(f"    attaquant : en-tête v1 réécrit, version 1 -> "
        f"{Header.unpack(forged[:Header.SIZE]).version} (4 octets modifiés)")
    ok = try_install(dev, forged, "v1 avec version falsifiée à 99")
    running = dev.running_content
    vuln = running is not None and b"debug_password" in running
    log(f"    firmware actif : {running[:40]!r}")
    log(f"    compteur monotone = {dev.storage.min_version} "
        f"(la vraie v3 du constructeur sera désormais refusée)")
    log(f"    => ATTAQUE {'RÉUSSIE' if ok and vuln else 'ÉCHOUÉE'}\n")
    return ok and vuln


def run_fixed() -> bool:
    log("=== 2. Chaîne CORRIGÉE : signature de l'en-tête (qui contient le haché) ===")
    root = RootAuthority.generate()
    keys = [SigningKey.create(root, Alg.ED25519), SigningKey.create(root, Alg.MLDSA65)]
    v1 = build_image(FW_V1, 1, keys).pack()
    v2 = build_image(FW_V2, 2, keys).pack()
    dev = Bootloader(root.public_keys(), Alg.ED25519 | Alg.MLDSA65)

    try_install(dev, v1, "installation usine v1")
    try_install(dev, v2, "mise à jour légitime v2")
    log(f"    compteur monotone = {dev.storage.min_version}")
    try_install(dev, v1, "rejeu direct de v1 (version 1)")
    forged = forge_version(v1, 99)
    ok = try_install(dev, forged, "v1 avec version falsifiée à 99")
    log(f"    firmware actif : version {dev.running_version}, "
        f"compteur monotone = {dev.storage.min_version}")
    log(f"    => ATTAQUE {'RÉUSSIE' if ok else 'ÉCHOUÉE'}\n")
    return ok


if __name__ == "__main__":
    naive_ok = run_naive()
    fixed_ok = run_fixed()
    log(f"Résumé : chaîne naïve compromise = {naive_ok} ; chaîne corrigée compromise = {fixed_ok}")
    sys.exit(0 if naive_ok and not fixed_ok else 1)
