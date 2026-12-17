import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secureboot_pq import Alg, Bootloader, RootAuthority, SigningKey  # noqa: E402

DUAL = Alg.ED25519 | Alg.MLDSA65


@pytest.fixture(scope="session")
def root():
    return RootAuthority.generate()


@pytest.fixture(scope="session")
def keys(root):
    """Une clé de signature certifiée par algorithme (générée une fois : ML-DSA est lent en Python)."""
    return {a: SigningKey.create(root, a) for a in (Alg.ED25519, Alg.MLDSA44, Alg.MLDSA65)}


@pytest.fixture
def dual_device(root):
    return Bootloader(root.public_keys(), DUAL)


@pytest.fixture
def fw():
    return b"\x7fFIRMWARE" + bytes(range(256)) * 8
