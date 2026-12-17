"""Version NAÏVE (vulnérable) de la chaîne de mise à jour, pour l'attaque.

Défaut volontaire : la signature porte sur le CONTENU seulement. L'en-tête
(dont le champ `version` utilisé par l'anti-retour) n'est pas authentifié.

Format naïf :  en-tête (48 o) | contenu | u16 longueur | signature Ed25519(contenu)

Le chargeur naïf vérifie pourtant « tout » : le haché, la signature, le
compteur de version. Mais il compare le compteur à une valeur que
l'attaquant peut écrire librement.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

from .algorithms import Alg, scheme
from .device import BadSignature, HashMismatch, MalformedImage, MonotonicStorage, RollbackRefused
from .formats import FormatError, Header, Reader


def naive_sign(content: bytes, version: int, sk: bytes, device_class: int = 1) -> bytes:
    hdr = Header(version=version, size=len(content),
                 content_hash=hashlib.sha256(content).digest(),
                 algs=Alg.ED25519, device_class=device_class)
    sig, _ = scheme(Alg.ED25519).sign(sk, content)  # <-- DÉFAUT : l'en-tête n'est pas signé
    return hdr.pack() + content + struct.pack(">H", len(sig)) + sig


def naive_parse(raw: bytes) -> tuple[Header, bytes, bytes]:
    r = Reader(raw)
    hdr = Header.unpack(r.take(Header.SIZE))
    content = r.take(hdr.size)
    sig = r.take(r.u16())
    r.done()
    return hdr, content, sig


class NaiveBootloader:
    def __init__(self, pk: bytes, storage: MonotonicStorage | None = None):
        self.pk = pk
        self.storage = storage or MonotonicStorage()
        self.active: tuple[Header, bytes] | None = None

    def install(self, raw: bytes) -> int:
        try:
            hdr, content, sig = naive_parse(raw)
        except FormatError as e:
            raise MalformedImage(str(e)) from e
        if not hmac.compare_digest(hashlib.sha256(content).digest(), hdr.content_hash):
            raise HashMismatch("haché du contenu incorrect")
        if not scheme(Alg.ED25519).verify(self.pk, content, sig):
            raise BadSignature("signature invalide")
        if hdr.version < self.storage.min_version:  # version NON authentifiée
            raise RollbackRefused(f"version {hdr.version} < {self.storage.min_version}")
        self.active = (hdr, content)
        self.storage.raise_version(hdr.version)
        return hdr.version

    @property
    def running_content(self) -> bytes | None:
        return self.active[1] if self.active else None
