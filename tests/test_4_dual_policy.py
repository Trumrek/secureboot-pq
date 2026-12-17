"""Étape 4 du socle : double signature Ed25519 + ML-DSA, les deux exigées."""
import pytest

from secureboot_pq import Alg, Bootloader, build_image
from secureboot_pq.device import BadSignature, PolicyViolation
from secureboot_pq.formats import Header

from conftest import DUAL


def test_dual_signed_image_accepted(dual_device, keys, fw):
    res = dual_device.install(build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]]).pack())
    assert res.algs == DUAL and len(res.key_ids) == 2


@pytest.mark.parametrize("only", [Alg.ED25519, Alg.MLDSA65, Alg.MLDSA44])
def test_single_signature_refused(dual_device, keys, fw, only):
    """Un attaquant qui casse UN seul des deux schémas ne passe pas (pas de repli)."""
    with pytest.raises(PolicyViolation):
        dual_device.install(build_image(fw, 1, [keys[only]]).pack())


def test_header_lying_about_algs_refused(dual_device, keys, fw):
    """L'en-tête annonce les deux algorithmes mais une signature manque."""
    img = build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]])
    img.sigs.sigs = [s for s in img.sigs.sigs if s.alg == Alg.ED25519]
    with pytest.raises(BadSignature):
        dual_device.install(img.pack())


@pytest.mark.parametrize("broken", [Alg.ED25519, Alg.MLDSA65])
def test_one_invalid_signature_is_enough_to_refuse(dual_device, keys, fw, broken):
    img = build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65]])
    for s in img.sigs.sigs:
        if s.alg == broken:
            v = bytearray(s.value); v[0] ^= 1; s.value = bytes(v)
    with pytest.raises(BadSignature):
        dual_device.install(img.pack())


def test_extra_algorithm_tolerated(dual_device, keys, fw):
    """Une signature supplémentaire (ML-DSA-44) n'est pas exigée mais ne gêne pas."""
    raw = build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA44], keys[Alg.MLDSA65]]).pack()
    assert dual_device.install(raw).version == 1


def test_downgrade_of_alg_field_breaks_signature(dual_device, keys, fw):
    """Modifier le masque d'algorithmes de l'en-tête invalide les signatures."""
    raw = bytearray(build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA65],
                                        keys[Alg.MLDSA44]]).pack())
    raw[5] = DUAL  # retire ML-DSA-44 du masque
    with pytest.raises(BadSignature):
        dual_device.install(bytes(raw))


def test_two_keys_same_alg_refused_by_tool(keys, root, fw):
    from secureboot_pq import SigningKey
    with pytest.raises(ValueError):
        build_image(fw, 1, [keys[Alg.ED25519], SigningKey.create(root, Alg.ED25519)])


def test_ml_dsa44_and_65_policy(root, keys, fw):
    dev = Bootloader(root.public_keys(), Alg.ED25519 | Alg.MLDSA44)
    assert dev.install(build_image(fw, 1, [keys[Alg.ED25519], keys[Alg.MLDSA44]]).pack())
    assert Header.SIZE == 48
