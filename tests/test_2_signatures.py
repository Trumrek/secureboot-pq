"""Étape 2 du socle : signature Ed25519, ML-DSA-44 et ML-DSA-65."""
import pytest

from secureboot_pq import Alg, Bootloader, build_image, scheme
from secureboot_pq.device import BadSignature, BadCertificate
from secureboot_pq.formats import Header

SINGLE = [Alg.ED25519, Alg.MLDSA44, Alg.MLDSA65]

EXPECTED_SIZES = {  # (clé publique, signature) en octets
    Alg.ED25519: (32, 64),
    Alg.MLDSA44: (1312, 2420),   # FIPS 204, table 2
    Alg.MLDSA65: (1952, 3309),
}


@pytest.mark.parametrize("alg", SINGLE)
def test_primitive_sign_verify(alg):
    s = scheme(alg)
    pk, sk = s.keygen()
    sig, _ = s.sign(sk, b"message")
    assert s.verify(pk, b"message", sig)
    assert not s.verify(pk, b"messagf", sig)
    bad = bytearray(sig); bad[len(bad) // 2] ^= 1
    assert not s.verify(pk, b"message", bytes(bad))
    assert not s.verify(pk, b"message", sig[:-1])  # taille incorrecte : rejet, pas d'exception
    assert (len(pk), len(sig)) == EXPECTED_SIZES[alg]


@pytest.mark.parametrize("alg", SINGLE)
def test_image_accepted_with_single_alg_policy(root, keys, fw, alg):
    dev = Bootloader(root.public_keys(), alg)
    res = dev.install(build_image(fw, 1, [keys[alg]]).pack())
    assert res.version == 1 and dev.running_version == 1


@pytest.mark.parametrize("alg", SINGLE)
def test_header_tampering_breaks_signature(root, keys, fw, alg):
    dev = Bootloader(root.public_keys(), alg)
    raw = bytearray(build_image(fw, 1, [keys[alg]]).pack())
    raw[9] ^= 0x01  # un bit du champ version
    with pytest.raises(BadSignature):
        dev.install(bytes(raw))


def test_signature_from_uncertified_key_rejected(root, keys, fw):
    """Une image signée par une clé valide mais présentant le certificat d'une autre clé."""
    from secureboot_pq import SigningKey
    other = SigningKey.create(root, Alg.ED25519)
    img = build_image(fw, 1, [other])
    img.certs = [keys[Alg.ED25519].cert]  # certificat d'une autre clé
    dev = Bootloader(root.public_keys(), Alg.ED25519)
    with pytest.raises(BadSignature):
        dev.install(img.pack())


def test_cert_with_modified_pk_rejected(root, keys, fw):
    img = build_image(fw, 1, [keys[Alg.ED25519]])
    c = img.certs[0]
    c.pk = bytes(32)
    dev = Bootloader(root.public_keys(), Alg.ED25519)
    with pytest.raises(BadCertificate):
        dev.install(img.pack())


def test_domain_separation(keys):
    """Une signature d'image ne vérifie pas comme signature d'autre chose (même octets d'en-tête)."""
    k = keys[Alg.ED25519].key
    hdr = Header(1, 0, bytes(32), Alg.ED25519).pack()
    sig = k.sign(b"SBPQ-IMAGE-v1\x00" + hdr)
    assert scheme(Alg.ED25519).verify(k.pk, b"SBPQ-IMAGE-v1\x00" + hdr, sig.value)
    assert not scheme(Alg.ED25519).verify(k.pk, b"SBPQ-KEYCERT-v1\x00" + hdr, sig.value)
