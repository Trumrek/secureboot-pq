"""Côté objet : chargeur de démarrage simulé qui accepte ou refuse une image.

L'objet possède :
- en ROM/OTP : les clés publiques racine et la politique (non modifiables) ;
- en stockage monotone (OTP, RPMB, fusibles...) : la version minimale admise,
  le numéro de la dernière CRL et la liste des clés révoquées. Ces valeurs ne
  peuvent qu'augmenter ;
- un emplacement flash pour l'image active.

Ordre des vérifications dans `install` :
 1. analyse bornée du format, taille <= emplacement flash ;
 2. classe d'objet ;
 3. haché SHA-256 du contenu (comparaison à temps constant) ;
 4. politique : chaque algorithme exigé doit être annoncé ET vérifié
    (pas de repli vers un sous-ensemble : anti-« downgrade ») ;
 5. pour chaque algorithme : certificat valide sous TOUTES les clés racine,
    clé non révoquée, signature de l'en-tête valide ;
 6. anti-retour sur la version AUTHENTIFIÉE ;
 7. écriture en flash puis mise à jour du compteur monotone.
Aucune donnée n'est utilisée pour une décision avant d'être authentifiée.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .algorithms import Alg, mask_name, scheme, split
from .formats import CRL, FormatError, Image, KeyCert, SigBlock, key_id


# ----------------------------------------------------------------------- erreurs
class SecureBootError(Exception):
    """Image refusée par le chargeur."""


class MalformedImage(SecureBootError):
    pass


class WrongDevice(SecureBootError):
    pass


class HashMismatch(SecureBootError):
    pass


class PolicyViolation(SecureBootError):
    pass


class BadCertificate(SecureBootError):
    pass


class RevokedKey(SecureBootError):
    pass


class BadSignature(SecureBootError):
    pass


class RollbackRefused(SecureBootError):
    pass


class BadCRL(SecureBootError):
    pass


# ----------------------------------------------------------------------- stockage monotone
@dataclass
class MonotonicStorage:
    """Simule un stockage à valeurs croissantes (compteur OTP / RPMB).

    Les setters refusent toute diminution : même un bug du chargeur ne peut
    pas faire reculer le compteur. Avec `path`, l'état est persisté de façon
    atomique (fichier temporaire + rename) pour survivre à une coupure.
    """

    path: Path | None = None
    min_version: int = 0
    crl_number: int = 0
    revoked: set[bytes] = field(default_factory=set)

    def __post_init__(self):
        if self.path and Path(self.path).exists():
            d = json.loads(Path(self.path).read_text())
            self.min_version = d["min_version"]
            self.crl_number = d["crl_number"]
            self.revoked = {bytes.fromhex(k) for k in d["revoked"]}

    def raise_version(self, v: int) -> None:
        if v < self.min_version:
            raise ValueError("le compteur monotone ne peut pas diminuer")
        self.min_version = v
        self._flush()

    def apply_revocation(self, number: int, revoked: list[bytes]) -> None:
        if number <= self.crl_number:
            raise ValueError("numéro de CRL non croissant")
        self.crl_number = number
        self.revoked |= set(revoked)  # une révocation est définitive
        self._flush()

    def _flush(self) -> None:
        if not self.path:
            return
        tmp = Path(str(self.path) + ".tmp")
        tmp.write_text(json.dumps({
            "min_version": self.min_version,
            "crl_number": self.crl_number,
            "revoked": sorted(k.hex() for k in self.revoked),
        }))
        os.replace(tmp, self.path)


@dataclass
class BootResult:
    version: int
    algs: int
    key_ids: list[bytes]


# ----------------------------------------------------------------------- chargeur
class Bootloader:
    def __init__(self, root_pks: dict[int, bytes], policy: int,
                 storage: MonotonicStorage | None = None,
                 device_class: int = 1, flash_slot: int = 256 * 1024,
                 verify_cache: dict | None = None):
        if not policy:
            raise ValueError("politique vide")
        self.root_pks = {int(a): pk for a, pk in root_pks.items()}
        self.policy = int(policy)
        self.storage = storage or MonotonicStorage()
        self.device_class = device_class
        self.flash_slot = flash_slot
        self.active: Image | None = None
        # Simulation de parc uniquement : mémorise le résultat des vérifications
        # cryptographiques (déterministes, indépendantes de l'état de l'objet)
        # pour ne pas refaire 1000 fois la même vérification ML-DSA en Python.
        self._cache = verify_cache

    def _sig_ok(self, alg: int, pk: bytes, msg: bytes, sig: bytes) -> bool:
        if self._cache is None:
            return scheme(alg).verify(pk, msg, sig)
        k = (alg, pk, msg, sig)
        if k not in self._cache:
            self._cache[k] = scheme(alg).verify(pk, msg, sig)
        return self._cache[k]

    # ------------------------------------------------------------- vérifications
    def _verify_root_sigs(self, msg: bytes, block: SigBlock, what: str, exc) -> None:
        """Toutes les clés racine doivent avoir signé (politique « ET »)."""
        for alg, pk in self.root_pks.items():
            cands = block.find(alg, key_id(alg, pk))
            if len(cands) != 1 or not self._sig_ok(alg, pk, msg, cands[0].value):
                raise exc(f"{what} : signature racine {scheme(alg).name} absente ou invalide")

    def verify_cert(self, cert: KeyCert) -> None:
        self._verify_root_sigs(cert.signed_message(), cert.root_sigs, "certificat",
                               BadCertificate)
        if cert.key_id in self.storage.revoked:
            raise RevokedKey(f"clé {cert.key_id.hex()} révoquée")

    def verify(self, raw: bytes) -> tuple[Image, BootResult]:
        try:
            img = Image.unpack(raw, max_size=self.flash_slot)
        except FormatError as e:
            raise MalformedImage(str(e)) from e
        h = img.header

        if h.device_class != self.device_class:
            raise WrongDevice(f"image pour la classe {h.device_class}, "
                              f"objet de classe {self.device_class}")

        if not hmac.compare_digest(hashlib.sha256(img.content).digest(), h.content_hash):
            raise HashMismatch("le haché du contenu ne correspond pas à l'en-tête")

        if (h.algs & self.policy) != self.policy:
            raise PolicyViolation(
                f"politique exige {mask_name(self.policy)}, image annonce {mask_name(h.algs)}")

        msg = img.signed_message()
        used = []
        for alg in split(self.policy):
            certs = [c for c in img.certs if c.alg == alg]
            if len(certs) != 1:
                raise PolicyViolation(f"il faut exactement un certificat {scheme(alg).name}")
            cert = certs[0]
            self.verify_cert(cert)
            sigs = img.sigs.find(alg, cert.key_id)
            if len(sigs) != 1:
                raise BadSignature(f"signature {scheme(alg).name} absente")
            if not self._sig_ok(alg, cert.pk, msg, sigs[0].value):
                raise BadSignature(f"signature {scheme(alg).name} invalide")
            used.append(cert.key_id)

        # Anti-retour : la version vient d'un en-tête maintenant authentifié.
        if h.version < self.storage.min_version:
            raise RollbackRefused(
                f"version {h.version} < version minimale {self.storage.min_version}")

        return img, BootResult(h.version, h.algs, used)

    def install(self, raw: bytes) -> BootResult:
        img, res = self.verify(raw)
        self.active = img                      # 1. écriture en flash
        self.storage.raise_version(res.version)  # 2. puis le compteur avance
        return res

    def apply_crl(self, raw: bytes) -> int:
        """Applique une liste de révocation signée par la racine."""
        try:
            crl = CRL.unpack(raw)
        except FormatError as e:
            raise BadCRL(str(e)) from e
        self._verify_root_sigs(crl.signed_message(), crl.root_sigs, "CRL", BadCRL)
        if crl.number <= self.storage.crl_number:
            raise BadCRL(f"CRL n°{crl.number} pas plus récente que n°{self.storage.crl_number}")
        self.storage.apply_revocation(crl.number, crl.revoked)
        return crl.number

    @property
    def running_version(self) -> int | None:
        return self.active.header.version if self.active else None


__all__ = [n for n in dir() if not n.startswith("_")] + ["Alg"]
