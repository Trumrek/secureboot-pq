"""Primitives de signature utilisées par la chaîne de mise à jour.

Chaque algorithme est exposé derrière la même interface (keygen / sign / verify)
et identifié par un bit, ce qui permet d'exprimer une politique comme un
masque (ex. ED25519 | MLDSA65 = « les deux sont exigées »).

- Ed25519 : bibliothèque `cryptography` (implémentation C, OpenSSL).
- ML-DSA-44 / ML-DSA-65 : `dilithium-py` (FIPS 204, Python pur).
- LMS (RFC 8554, extension) : `pyhsslms`. Signature À ÉTAT : la clé privée
  change à chaque signature et doit être persistée, sinon une feuille de
  l'arbre est réutilisée et la sécurité s'effondre.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65

try:  # extension LMS, facultative
    import pyhsslms as _lms
except ImportError:  # pragma: no cover
    _lms = None


class Alg(enum.IntFlag):
    """Identifiants d'algorithmes (un bit chacun, combinables en politique)."""

    ED25519 = 0x01
    MLDSA44 = 0x02
    MLDSA65 = 0x04
    LMS = 0x08


# Contexte FIPS 204 : sépare nos signatures de tout autre usage de la même clé.
MLDSA_CTX = b"SecureBoot-PQ"


@dataclass(frozen=True)
class Scheme:
    alg: Alg
    name: str
    keygen: Callable[[], tuple[bytes, bytes]]  # -> (pk, sk)
    sign: Callable[[bytes, bytes], tuple[bytes, bytes]]  # (sk, msg) -> (sig, sk')
    verify: Callable[[bytes, bytes, bytes], bool]  # (pk, msg, sig)
    stateful: bool = False


# --------------------------------------------------------------------------- Ed25519
def _ed_keygen() -> tuple[bytes, bytes]:
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    skb = sk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return pk, skb


def _ed_sign(sk: bytes, msg: bytes) -> tuple[bytes, bytes]:
    return Ed25519PrivateKey.from_private_bytes(sk).sign(msg), sk


def _ed_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# --------------------------------------------------------------------------- ML-DSA
def _mldsa(impl, alg: Alg, name: str) -> Scheme:
    def keygen():
        return impl.keygen()

    def sign(sk, msg):
        # Variante « hedged » (aléa frais) par défaut, recommandée par FIPS 204.
        return impl.sign(sk, msg, ctx=MLDSA_CTX), sk

    def verify(pk, msg, sig):
        try:
            return bool(impl.verify(pk, msg, sig, ctx=MLDSA_CTX))
        except Exception:  # entrée malformée -> rejet, jamais d'exception
            return False

    return Scheme(alg, name, keygen, sign, verify)


# --------------------------------------------------------------------------- LMS
def _lms_keygen() -> tuple[bytes, bytes]:
    if _lms is None:  # pragma: no cover
        raise RuntimeError("pyhsslms non installé")
    k = _lms.LmsPrivateKey(_lms.lms_sha256_m32_h10, _lms.lmots_sha256_n32_w4)
    return k.publicKey().serialize(), k.serialize()


def _lms_sign(sk: bytes, msg: bytes) -> tuple[bytes, bytes]:
    k = _lms.LmsPrivateKey.deserialize(sk)
    if k.is_exhausted():
        raise RuntimeError("clé LMS épuisée")
    sig = k.sign(msg)
    return sig, k.serialize()  # nouvel état : DOIT remplacer l'ancien


def _lms_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        return bool(_lms.LmsPublicKey.deserialize(pk).verify(msg, sig))
    except Exception:
        return False


SCHEMES: dict[Alg, Scheme] = {
    Alg.ED25519: Scheme(Alg.ED25519, "Ed25519", _ed_keygen, _ed_sign, _ed_verify),
    Alg.MLDSA44: _mldsa(ML_DSA_44, Alg.MLDSA44, "ML-DSA-44"),
    Alg.MLDSA65: _mldsa(ML_DSA_65, Alg.MLDSA65, "ML-DSA-65"),
}
if _lms is not None:
    SCHEMES[Alg.LMS] = Scheme(
        Alg.LMS, "LMS-SHA256-H10-W4", _lms_keygen, _lms_sign, _lms_verify, stateful=True
    )


def scheme(alg: int) -> Scheme:
    try:
        return SCHEMES[Alg(alg)]
    except (ValueError, KeyError):
        raise ValueError(f"algorithme inconnu : {alg:#x}") from None


def split(mask: int) -> list[Alg]:
    """Décompose un masque de politique en liste d'algorithmes (ordre stable)."""
    return [a for a in Alg if a & mask]


def mask_name(mask: int) -> str:
    return " + ".join(scheme(a).name for a in split(mask)) or "(aucun)"
