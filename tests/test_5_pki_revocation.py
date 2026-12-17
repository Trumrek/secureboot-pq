"""Fuite de clé : racine hors ligne, certificats, CRL et rotation."""
import pytest

from secureboot_pq import Alg, Bootloader, KeyPair, RootAuthority, SigningKey, build_image
from secureboot_pq.device import BadCertificate, BadCRL, RevokedKey
from secureboot_pq.formats import CRL

from conftest import DUAL


def test_revoked_key_refused_then_rotation_works(root, fw):
    ed, ml = SigningKey.create(root, Alg.ED25519), SigningKey.create(root, Alg.MLDSA65)
    dev = Bootloader(root.public_keys(), DUAL)
    dev.install(build_image(fw, 1, [ed, ml]).pack())
    dev.apply_crl(root.issue_crl(1, [ml.cert.key_id]).pack())
    with pytest.raises(RevokedKey):
        dev.install(build_image(fw, 2, [ed, ml]).pack())
    ml2 = SigningKey.create(root, Alg.MLDSA65)
    assert dev.install(build_image(fw, 2, [ed, ml2]).pack()).version == 2


def test_crl_must_be_signed_by_all_roots(root):
    dev = Bootloader(root.public_keys(), DUAL)
    crl = root.issue_crl(1, [])
    crl.root_sigs.sigs = crl.root_sigs.sigs[:1]  # une seule signature racine
    with pytest.raises(BadCRL):
        dev.apply_crl(crl.pack())


def test_forged_crl_refused(root):
    dev = Bootloader(root.public_keys(), DUAL)
    rogue = RootAuthority.generate()
    with pytest.raises(BadCRL):
        dev.apply_crl(rogue.issue_crl(1, []).pack())


def test_crl_replay_and_rollback_refused(root):
    dev = Bootloader(root.public_keys(), DUAL)
    c1, c2 = root.issue_crl(1, [b"A" * 8]).pack(), root.issue_crl(2, [b"B" * 8]).pack()
    dev.apply_crl(c2)
    for old in (c1, c2):
        with pytest.raises(BadCRL):
            dev.apply_crl(old)
    assert dev.storage.crl_number == 2


def test_revocation_is_cumulative(root):
    dev = Bootloader(root.public_keys(), DUAL)
    dev.apply_crl(root.issue_crl(1, [b"A" * 8]).pack())
    dev.apply_crl(root.issue_crl(2, [b"B" * 8]).pack())  # n'énumère pas A
    assert dev.storage.revoked == {b"A" * 8, b"B" * 8}


def test_cert_from_rogue_root_refused(root, fw):
    rogue = RootAuthority.generate()
    ed = SigningKey.create(rogue, Alg.ED25519)
    ml = SigningKey.create(rogue, Alg.MLDSA65)
    dev = Bootloader(root.public_keys(), DUAL)
    with pytest.raises(BadCertificate):
        dev.install(build_image(fw, 1, [ed, ml]).pack())


def test_cert_signature_not_reusable_as_crl(root):
    """Séparation de domaine : la signature racine d'un certificat ne vaut pas pour une CRL."""
    kp = KeyPair.generate(Alg.ED25519)
    cert = root.certify(kp)
    crl = CRL(1, [])
    crl.root_sigs = cert.root_sigs
    with pytest.raises(BadCRL):
        Bootloader(root.public_keys(), DUAL).apply_crl(crl.pack())


def test_root_save_load(tmp_path, root):
    root.save(tmp_path / "r.json")
    back = RootAuthority.load(tmp_path / "r.json")
    assert back.fingerprint() == root.fingerprint()
