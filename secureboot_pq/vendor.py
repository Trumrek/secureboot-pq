"""Côté constructeur : clé racine hors ligne, clés de signature, signature d'images.

Hiérarchie de clés (voir rapport, section « fuite de la clé de signature ») :

    racine hors ligne (Ed25519 + ML-DSA-65)   -> empreinte gravée dans l'objet
        |  certifie
        v
    clés de signature en ligne (révocables)   -> signent les images
        |  signent
        v
    images de firmware

La racine ne sert qu'à émettre des certificats et des CRL ; elle reste dans un
coffre (HSM, machine déconnectée). Si une clé de signature fuit, on la révoque
et on en certifie une nouvelle, sans toucher au parc d'objets.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .algorithms import Alg, scheme, split
from .formats import CRL, Header, Image, KeyCert, Sig, SigBlock, key_id


@dataclass
class KeyPair:
    alg: int
    pk: bytes
    sk: bytes

    @classmethod
    def generate(cls, alg: int) -> "KeyPair":
        pk, sk = scheme(alg).keygen()
        return cls(int(alg), pk, sk)

    @property
    def key_id(self) -> bytes:
        return key_id(self.alg, self.pk)

    def sign(self, msg: bytes) -> Sig:
        value, new_sk = scheme(self.alg).sign(self.sk, msg)
        self.sk = new_sk  # LMS : l'état avance ; ne jamais réutiliser l'ancien
        return Sig(self.alg, self.key_id, value)

    def to_json(self) -> dict:
        return {"alg": self.alg, "pk": self.pk.hex(), "sk": self.sk.hex()}

    @classmethod
    def from_json(cls, d: dict) -> "KeyPair":
        return cls(d["alg"], bytes.fromhex(d["pk"]), bytes.fromhex(d["sk"]))


def sign_all(keys: list[KeyPair], msg: bytes) -> SigBlock:
    return SigBlock([k.sign(msg) for k in keys])


class RootAuthority:
    """Clé racine hors ligne (une paire par algorithme, toutes exigées)."""

    DEFAULT = Alg.ED25519 | Alg.MLDSA65

    def __init__(self, keys: list[KeyPair]):
        self.keys = keys
        self._next_serial = 1

    @classmethod
    def generate(cls, algs: int = DEFAULT) -> "RootAuthority":
        return cls([KeyPair.generate(a) for a in split(algs)])

    @property
    def algs(self) -> int:
        m = 0
        for k in self.keys:
            m |= k.alg
        return m

    def public_keys(self) -> dict[int, bytes]:
        """Ce qui est gravé dans la ROM / OTP de l'objet."""
        return {k.alg: k.pk for k in self.keys}

    def fingerprint(self) -> str:
        h = hashlib.sha256()
        for alg, pk in sorted(self.public_keys().items()):
            h.update(bytes([alg]) + pk)
        return h.hexdigest()

    def certify(self, signing_key: KeyPair, serial: int | None = None) -> KeyCert:
        if serial is None:
            serial = self._next_serial
        self._next_serial = max(self._next_serial, serial + 1)
        cert = KeyCert(signing_key.alg, serial, signing_key.pk)
        cert.root_sigs = sign_all(self.keys, cert.signed_message())
        return cert

    def issue_crl(self, number: int, revoked: list[bytes]) -> CRL:
        crl = CRL(number, list(revoked))
        crl.root_sigs = sign_all(self.keys, crl.signed_message())
        return crl

    # ---------------------------------------------------------------- persistance
    def save(self, path: Path) -> None:
        Path(path).write_text(json.dumps(
            {"keys": [k.to_json() for k in self.keys], "next_serial": self._next_serial},
            indent=1))

    @classmethod
    def load(cls, path: Path) -> "RootAuthority":
        d = json.loads(Path(path).read_text())
        ra = cls([KeyPair.from_json(k) for k in d["keys"]])
        ra._next_serial = d.get("next_serial", 1)
        return ra


@dataclass
class SigningKey:
    """Clé de signature en ligne + son certificat émis par la racine."""

    key: KeyPair
    cert: KeyCert

    @classmethod
    def create(cls, root: RootAuthority, alg: int) -> "SigningKey":
        kp = KeyPair.generate(alg)
        return cls(kp, root.certify(kp))

    def to_json(self) -> dict:
        return {"key": self.key.to_json(), "cert": self.cert.pack().hex()}

    @classmethod
    def from_json(cls, d: dict) -> "SigningKey":
        return cls(KeyPair.from_json(d["key"]), KeyCert.unpack(bytes.fromhex(d["cert"])))


def build_image(content: bytes, version: int, signers: list[SigningKey],
                device_class: int = 1) -> Image:
    """Construit et signe une image (outil de signature du constructeur)."""
    algs = 0
    for s in signers:
        if algs & s.key.alg:
            raise ValueError("deux clés du même algorithme")
        algs |= s.key.alg
    hdr = Header(version=version, size=len(content),
                 content_hash=hashlib.sha256(content).digest(),
                 algs=algs, device_class=device_class)
    # copie des certificats : l'image ne partage aucun objet mutable avec les clés
    img = Image(hdr, content, [KeyCert.unpack(s.cert.pack()) for s in signers], SigBlock())
    img.sigs = sign_all([s.key for s in signers], img.signed_message())
    return img
