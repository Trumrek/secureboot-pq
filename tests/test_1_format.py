"""Étape 1 du socle : format d'image (en-tête, contenu, signature)."""
import hashlib

import pytest

from secureboot_pq import Alg, Header, Image, build_image
from secureboot_pq.device import HashMismatch, MalformedImage, WrongDevice
from secureboot_pq.formats import CRL, FormatError, KeyCert

from conftest import DUAL


def test_header_is_48_bytes_and_roundtrips():
    h = Header(version=7, size=123, content_hash=b"\xaa" * 32, algs=DUAL, device_class=3)
    raw = h.pack()
    assert len(raw) == Header.SIZE == 48
    assert Header.unpack(raw) == h


def test_header_contains_required_fields(keys, fw):
    img = build_image(fw, 5, [keys[Alg.ED25519]])
    h = img.header
    assert h.version == 5
    assert h.size == len(fw)
    assert h.content_hash == hashlib.sha256(fw).digest()
    assert h.algs == Alg.ED25519


def test_image_roundtrip(keys, fw):
    img = build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]])
    raw = img.pack()
    back = Image.unpack(raw)
    assert back.pack() == raw
    assert back.content == fw
    assert len(back.certs) == 2 and len(back.sigs.sigs) == 2


@pytest.mark.parametrize("cut", [0, 10, 47, 48, 100, -1, -10])
def test_truncated_image_is_rejected(dual_device, keys, fw, cut):
    raw = build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]]).pack()
    with pytest.raises(MalformedImage):
        dual_device.install(raw[:cut])


def test_trailing_garbage_rejected(dual_device, keys, fw):
    raw = build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]]).pack()
    with pytest.raises(MalformedImage):
        dual_device.install(raw + b"\x00")


def test_bad_magic_rejected(dual_device, keys, fw):
    raw = bytearray(build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]]).pack())
    raw[0:4] = b"EVIL"
    with pytest.raises(MalformedImage):
        dual_device.install(bytes(raw))


def test_oversized_image_rejected(root, keys):
    from secureboot_pq import Bootloader
    dev = Bootloader(root.public_keys(), Alg.ED25519, flash_slot=4096)
    raw = build_image(bytes(5000), 1, [keys[Alg.ED25519]]).pack()
    with pytest.raises(MalformedImage):
        dev.install(raw)


def test_modified_content_rejected(dual_device, keys, fw):
    raw = bytearray(build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]]).pack())
    raw[Header.SIZE + 5] ^= 0x01  # un bit du firmware
    with pytest.raises(HashMismatch):
        dual_device.install(bytes(raw))


def test_wrong_device_class_rejected(dual_device, keys, fw):
    raw = build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]], device_class=2).pack()
    with pytest.raises(WrongDevice):
        dual_device.install(raw)


def test_cert_and_crl_roundtrip(root, keys):
    c = keys[Alg.MLDSA65].cert
    assert KeyCert.unpack(c.pack()).pack() == c.pack()
    crl = root.issue_crl(3, [c.key_id])
    assert CRL.unpack(crl.pack()).pack() == crl.pack()
    with pytest.raises(FormatError):
        CRL.unpack(crl.pack()[:-1])
