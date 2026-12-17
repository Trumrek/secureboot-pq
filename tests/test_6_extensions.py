"""Extensions : LMS (RFC 8554), ligne de commande, parc simulé."""
import json

import pytest

from secureboot_pq import Alg, Bootloader, SigningKey, build_image, scheme
from secureboot_pq.cli import main
from secureboot_pq.fleet import Fleet, FleetParams

lms = pytest.importorskip("pyhsslms")


def test_lms_state_advances_and_signatures_verify(root, fw):
    sk = SigningKey.create(root, Alg.LMS)
    before = sk.key.sk
    img1 = build_image(fw, 1, [sk])
    assert sk.key.sk != before  # l'état a avancé : ne jamais réutiliser l'ancien
    img2 = build_image(fw, 2, [sk])
    assert img1.sigs.sigs[0].value != img2.sigs.sigs[0].value
    dev = Bootloader(root.public_keys(), Alg.LMS)
    dev.install(img1.pack()); dev.install(img2.pack())
    assert dev.running_version == 2


def test_lms_rejects_tampering():
    s = scheme(Alg.LMS)
    pk, sk = s.keygen()
    sig, _ = s.sign(sk, b"m")
    assert s.verify(pk, b"m", sig) and not s.verify(pk, b"n", sig)


def test_cli_end_to_end(tmp_path, capsys):
    d = tmp_path
    (d / "fw.bin").write_bytes(b"firmware" * 100)
    run = lambda *a: main([str(x) for x in a])  # noqa: E731
    assert run("root-init", "--out", d / "root.json", "--pub", d / "pub.json") == 0
    assert run("keygen", "--root", d / "root.json", "--alg", "ed25519", "--out", d / "ed.json") == 0
    assert run("keygen", "--root", d / "root.json", "--alg", "mldsa65", "--out", d / "ml.json") == 0
    for v in (1, 2):
        assert run("sign", "--key", d / "ed.json", "--key", d / "ml.json", "--version", v,
                   "--in", d / "fw.bin", "--out", d / f"v{v}.sbpq") == 0
    assert run("device-init", "--root-pub", d / "pub.json", "--device", d / "dev.json") == 0
    assert run("install", "--device", d / "dev.json", d / "v2.sbpq") == 0
    assert run("install", "--device", d / "dev.json", d / "v1.sbpq") == 1  # retour refusé
    kid = json.loads((d / "ml.json").read_text())
    from secureboot_pq import KeyCert
    kid = KeyCert.unpack(bytes.fromhex(kid["cert"])).key_id.hex()
    assert run("revoke", "--root", d / "root.json", "--number", 1, "--key-id", kid,
               "--out", d / "crl.bin") == 0
    assert run("apply-crl", "--device", d / "dev.json", d / "crl.bin") == 0
    assert run("install", "--device", d / "dev.json", d / "v2.sbpq") == 1  # clé révoquée
    assert "RevokedKey" in capsys.readouterr().out


def test_fleet_revocation_limits_compromise(root):
    p = dict(n=120, days=40, leak_day=5, attack_reach=0.05, seed=3)
    none = Fleet(FleetParams(detection_delay=None, **p), root=root).run()
    fast = Fleet(FleetParams(detection_delay=2, **p), root=root).run()
    assert fast.compromised[-1] < none.compromised[-1]
    assert fast.refused_attacks > 0 and none.refused_attacks == 0
    assert fast.revoked[-1] > 0.5
