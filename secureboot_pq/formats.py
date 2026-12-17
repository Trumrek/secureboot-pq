"""Formats binaires : en-tête d'image, bloc de signatures, certificat de clé, CRL.

Tous les entiers sont en big-endian. Chaque structure signée est préfixée par
une étiquette de domaine différente (DOMAIN_*) avant signature : une signature
d'image ne peut donc jamais être réinterprétée comme une signature de
certificat ou de CRL, et inversement.

Image complète :
    +--------------------+  48 octets, voir Header
    | en-tête            |
    +--------------------+
    | contenu (firmware) |  header.size octets
    +--------------------+
    | certificats        |  u8 nombre, puis (u32 longueur, certificat)*
    +--------------------+
    | signatures         |  SigBlock
    +--------------------+
Message signé = DOMAIN_IMAGE || en-tête   (l'en-tête contient le SHA-256 du
contenu, donc signer l'en-tête authentifie aussi le contenu).
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

MAGIC_IMAGE = b"SBPQ"
MAGIC_CERT = b"SBKC"
MAGIC_CRL = b"SBRL"
FORMAT_VERSION = 1

DOMAIN_IMAGE = b"SBPQ-IMAGE-v1\x00"
DOMAIN_CERT = b"SBPQ-KEYCERT-v1\x00"
DOMAIN_CRL = b"SBPQ-CRL-v1\x00"

KEY_ID_LEN = 8


class FormatError(ValueError):
    """Structure binaire malformée (troncature, champ invalide...)."""


def key_id(alg: int, pk: bytes) -> bytes:
    """Identifiant court d'une clé publique : SHA-256(alg || pk)[:8]."""
    return hashlib.sha256(bytes([alg]) + pk).digest()[:KEY_ID_LEN]


class Reader:
    """Lecture bornée : toute lecture au-delà du tampon lève FormatError."""

    def __init__(self, data: bytes):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise FormatError("structure tronquée")
        out = bytes(self.data[self.pos : self.pos + n])
        self.pos += n
        return out

    def unpack(self, fmt: str):
        size = struct.calcsize(fmt)
        return struct.unpack(fmt, self.take(size))

    def u8(self) -> int:
        return self.unpack(">B")[0]

    def u16(self) -> int:
        return self.unpack(">H")[0]

    def u32(self) -> int:
        return self.unpack(">I")[0]

    def done(self) -> None:
        if self.pos != len(self.data):
            raise FormatError("octets résiduels en fin de structure")


# --------------------------------------------------------------------------- en-tête
@dataclass
class Header:
    """En-tête d'image (48 octets).

    magic(4) fmt(1) algs(1) device_class(2) version(4) size(4) sha256(32)
    - algs : masque des algorithmes avec lesquels l'image est signée ;
    - device_class : modèle d'objet visé (empêche d'installer le firmware
      d'un autre produit, même s'il est signé par le même constructeur) ;
    - version : version de sécurité, comparée au compteur monotone.
    """

    version: int
    size: int
    content_hash: bytes
    algs: int
    device_class: int = 1
    fmt: int = FORMAT_VERSION
    magic: bytes = MAGIC_IMAGE

    STRUCT = struct.Struct(">4sBBHII32s")
    SIZE = STRUCT.size  # 48

    def pack(self) -> bytes:
        return self.STRUCT.pack(
            self.magic, self.fmt, self.algs, self.device_class,
            self.version, self.size, self.content_hash,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "Header":
        if len(raw) != cls.SIZE:
            raise FormatError("en-tête de taille incorrecte")
        magic, fmt, algs, dc, ver, size, h = cls.STRUCT.unpack(raw)
        return cls(version=ver, size=size, content_hash=h, algs=algs,
                   device_class=dc, fmt=fmt, magic=magic)


# --------------------------------------------------------------------------- signatures
@dataclass
class Sig:
    alg: int
    key_id: bytes
    value: bytes


@dataclass
class SigBlock:
    sigs: list[Sig] = field(default_factory=list)

    def pack(self) -> bytes:
        out = bytearray(struct.pack(">B", len(self.sigs)))
        for s in self.sigs:
            out += struct.pack(">B8sH", s.alg, s.key_id, len(s.value)) + s.value
        return bytes(out)

    @classmethod
    def read(cls, r: Reader) -> "SigBlock":
        n = r.u8()
        sigs = []
        for _ in range(n):
            alg, kid, ln = r.unpack(">B8sH")
            sigs.append(Sig(alg, kid, r.take(ln)))
        return cls(sigs)

    def find(self, alg: int, kid: bytes | None = None) -> list[Sig]:
        return [s for s in self.sigs if s.alg == alg and (kid is None or s.key_id == kid)]


# --------------------------------------------------------------------------- certificat de clé
@dataclass
class KeyCert:
    """Certificat d'une clé de signature, émis par la clé racine hors ligne.

    TBS = magic(4) fmt(1) alg(1) serial(4) pk_len(2) pk
    Le certificat est suivi d'un SigBlock contenant les signatures racine.
    """

    alg: int
    serial: int
    pk: bytes
    root_sigs: SigBlock = field(default_factory=SigBlock)

    @property
    def key_id(self) -> bytes:
        return key_id(self.alg, self.pk)

    def tbs(self) -> bytes:
        return (MAGIC_CERT + struct.pack(">BBIH", FORMAT_VERSION, self.alg,
                                         self.serial, len(self.pk)) + self.pk)

    def signed_message(self) -> bytes:
        return DOMAIN_CERT + self.tbs()

    def pack(self) -> bytes:
        return self.tbs() + self.root_sigs.pack()

    @classmethod
    def unpack(cls, raw: bytes) -> "KeyCert":
        r = Reader(raw)
        if r.take(4) != MAGIC_CERT:
            raise FormatError("magic de certificat invalide")
        fmt, alg, serial, ln = r.unpack(">BBIH")
        if fmt != FORMAT_VERSION:
            raise FormatError("version de format de certificat inconnue")
        pk = r.take(ln)
        sigs = SigBlock.read(r)
        r.done()
        return cls(alg, serial, pk, sigs)


# --------------------------------------------------------------------------- CRL
@dataclass
class CRL:
    """Liste de révocation des clés de signature, signée par la racine.

    TBS = magic(4) fmt(1) number(4) count(2) key_id(8)*
    `number` est monotone : l'objet refuse une CRL plus ancienne que la
    dernière appliquée (sinon un attaquant rejouerait une CRL vide).
    """

    number: int
    revoked: list[bytes]
    root_sigs: SigBlock = field(default_factory=SigBlock)

    def tbs(self) -> bytes:
        out = MAGIC_CRL + struct.pack(">BIH", FORMAT_VERSION, self.number, len(self.revoked))
        return out + b"".join(self.revoked)

    def signed_message(self) -> bytes:
        return DOMAIN_CRL + self.tbs()

    def pack(self) -> bytes:
        return self.tbs() + self.root_sigs.pack()

    @classmethod
    def unpack(cls, raw: bytes) -> "CRL":
        r = Reader(raw)
        if r.take(4) != MAGIC_CRL:
            raise FormatError("magic de CRL invalide")
        fmt, number, count = r.unpack(">BIH")
        if fmt != FORMAT_VERSION:
            raise FormatError("version de format de CRL inconnue")
        revoked = [r.take(KEY_ID_LEN) for _ in range(count)]
        sigs = SigBlock.read(r)
        r.done()
        return cls(number, revoked, sigs)


# --------------------------------------------------------------------------- image
@dataclass
class Image:
    header: Header
    content: bytes
    certs: list[KeyCert]
    sigs: SigBlock

    def signed_message(self) -> bytes:
        return DOMAIN_IMAGE + self.header.pack()

    def pack(self) -> bytes:
        out = bytearray(self.header.pack() + self.content)
        out += struct.pack(">B", len(self.certs))
        for c in self.certs:
            raw = c.pack()
            out += struct.pack(">I", len(raw)) + raw
        out += self.sigs.pack()
        return bytes(out)

    @classmethod
    def unpack(cls, raw: bytes, max_size: int | None = None) -> "Image":
        if max_size is not None and len(raw) > max_size:
            raise FormatError("image plus grande que l'emplacement flash")
        r = Reader(raw)
        hdr = Header.unpack(r.take(Header.SIZE))
        if hdr.magic != MAGIC_IMAGE:
            raise FormatError("magic d'image invalide")
        if hdr.fmt != FORMAT_VERSION:
            raise FormatError("version de format d'image inconnue")
        content = r.take(hdr.size)
        certs = []
        for _ in range(r.u8()):
            certs.append(KeyCert.unpack(r.take(r.u32())))
        sigs = SigBlock.read(r)
        r.done()
        return cls(hdr, content, certs, sigs)
