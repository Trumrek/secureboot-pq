"""Étape 3 du socle : compteur de version monotone, attaque de retour et sa correction."""
import json

import pytest

from secureboot_pq import Alg, Bootloader, MonotonicStorage, build_image, scheme
from secureboot_pq.device import BadSignature, RollbackRefused
from secureboot_pq.naive import NaiveBootloader, naive_sign

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "attacks"))
from rollback_attack import FW_V1, FW_V2, forge_version  # noqa: E402


def test_counter_advances_and_blocks_older(root, keys, fw):
    dev = Bootloader(root.public_keys(), Alg.ED25519)
    k = [keys[Alg.ED25519]]
    dev.install(build_image(fw, 3, k).pack())
    assert dev.storage.min_version == 3
    with pytest.raises(RollbackRefused):
        dev.install(build_image(fw, 2, k).pack())  # correctement signée, mais plus ancienne
    assert dev.running_version == 3


def test_same_version_reinstall_allowed(root, keys, fw):
    dev = Bootloader(root.public_keys(), Alg.ED25519)
    raw = build_image(fw, 3, [keys[Alg.ED25519]]).pack()
    dev.install(raw)
    dev.install(raw)  # réparation d'une flash corrompue
    assert dev.storage.min_version == 3


def test_refused_image_does_not_touch_counter(root, keys, fw):
    dev = Bootloader(root.public_keys(), Alg.ED25519)
    dev.install(build_image(fw, 2, [keys[Alg.ED25519]]).pack())
    raw = bytearray(build_image(fw, 9, [keys[Alg.ED25519]]).pack())
    raw[-1] ^= 1  # signature cassée
    with pytest.raises(BadSignature):
        dev.install(bytes(raw))
    assert dev.storage.min_version == 2


def test_storage_never_decreases():
    s = MonotonicStorage()
    s.raise_version(5)
    with pytest.raises(ValueError):
        s.raise_version(4)


def test_storage_persists_across_reboot(tmp_path, root, keys, fw):
    path = tmp_path / "otp.json"
    dev = Bootloader(root.public_keys(), Alg.ED25519, MonotonicStorage(path))
    dev.install(build_image(fw, 4, [keys[Alg.ED25519]]).pack())
    assert json.loads(path.read_text())["min_version"] == 4
    rebooted = Bootloader(root.public_keys(), Alg.ED25519, MonotonicStorage(path))
    with pytest.raises(RollbackRefused):
        rebooted.install(build_image(fw, 3, [keys[Alg.ED25519]]).pack())


# ---------------------------------------------------------------- attaque
def test_attack_succeeds_on_naive_chain():
    pk, sk = scheme(Alg.ED25519).keygen()
    v1, v2 = naive_sign(FW_V1, 1, sk), naive_sign(FW_V2, 2, sk)
    dev = NaiveBootloader(pk)
    dev.install(v2)
    with pytest.raises(RollbackRefused):
        dev.install(v1)
    dev.install(forge_version(v1, 99))  # ne lève pas : l'attaque passe
    assert b"debug_password" in dev.running_content
    assert dev.storage.min_version == 99  # déni de service sur les vraies mises à jour


@pytest.mark.parametrize("forged", [2, 3, 99, 2**32 - 1])
def test_attack_fails_on_fixed_chain(root, keys, forged):
    k = [keys[Alg.ED25519], keys[Alg.MLDSA65]]
    dev = Bootloader(root.public_keys(), Alg.ED25519 | Alg.MLDSA65)
    v1 = build_image(FW_V1, 1, k).pack()
    dev.install(build_image(FW_V2, 2, k).pack())
    with pytest.raises(BadSignature):
        dev.install(forge_version(v1, forged))
    assert dev.running_version == 2 and dev.storage.min_version == 2
