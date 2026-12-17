"""Interface en ligne de commande : `python -m secureboot_pq <commande>`.

Côté constructeur : root-init, keygen, sign, revoke, inspect
Côté objet (simulé) : device-init, install, apply-crl, status
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .algorithms import Alg, mask_name, scheme
from .device import Bootloader, MonotonicStorage, SecureBootError
from .formats import Image
from .vendor import RootAuthority, SigningKey, build_image

ALG_NAMES = {"ed25519": Alg.ED25519, "mldsa44": Alg.MLDSA44,
             "mldsa65": Alg.MLDSA65, "lms": Alg.LMS}


def parse_algs(s: str) -> int:
    m = 0
    for name in s.split(","):
        try:
            m |= ALG_NAMES[name.strip().lower()]
        except KeyError:
            raise argparse.ArgumentTypeError(f"algorithme inconnu : {name}")
    return m


# ------------------------------------------------------------------ constructeur
def cmd_root_init(a):
    root = RootAuthority.generate(a.algs)
    root.save(a.out)
    pub = {"root_pks": {str(k): v.hex() for k, v in root.public_keys().items()}}
    Path(a.pub).write_text(json.dumps(pub, indent=1))
    print(f"racine {mask_name(root.algs)} -> {a.out} (à garder HORS LIGNE)")
    print(f"clés publiques à graver dans l'objet -> {a.pub}")
    print(f"empreinte : {root.fingerprint()}")


def cmd_keygen(a):
    root = RootAuthority.load(a.root)
    sk = SigningKey.create(root, a.alg)
    root.save(a.root)  # compteur de numéros de série
    Path(a.out).write_text(json.dumps(sk.to_json()))
    print(f"clé {scheme(a.alg).name} n°{sk.cert.serial} id={sk.cert.key_id.hex()} -> {a.out}")


def cmd_sign(a):
    signers = [SigningKey.from_json(json.loads(Path(k).read_text())) for k in a.key]
    img = build_image(Path(a.input).read_bytes(), a.version, signers, a.device_class)
    Path(a.out).write_bytes(img.pack())
    for k, path in zip(signers, a.key):  # LMS : l'état de la clé a avancé
        Path(path).write_text(json.dumps(k.to_json()))
    print(f"image v{a.version} signée {mask_name(img.header.algs)} -> {a.out} "
          f"({len(img.pack())} octets)")


def cmd_revoke(a):
    root = RootAuthority.load(a.root)
    crl = root.issue_crl(a.number, [bytes.fromhex(k) for k in a.key_id])
    Path(a.out).write_bytes(crl.pack())
    print(f"CRL n°{a.number} ({len(crl.revoked)} clé(s)) -> {a.out}")


def cmd_inspect(a):
    img = Image.unpack(Path(a.image).read_bytes())
    h = img.header
    print(f"version       : {h.version}")
    print(f"classe        : {h.device_class}")
    print(f"taille        : {h.size} octets")
    print(f"sha256        : {h.content_hash.hex()}")
    print(f"algorithmes   : {mask_name(h.algs)}")
    for c in img.certs:
        print(f"certificat    : {scheme(c.alg).name} n°{c.serial} id={c.key_id.hex()}")
    for s in img.sigs.sigs:
        print(f"signature     : {scheme(s.alg).name} ({len(s.value)} octets)")


# ------------------------------------------------------------------ objet
def _load_device(path: str) -> Bootloader:
    d = json.loads(Path(path).read_text())
    storage = MonotonicStorage(Path(d["state"]))
    return Bootloader({int(k): bytes.fromhex(v) for k, v in d["root_pks"].items()},
                      d["policy"], storage, d["device_class"])


def cmd_device_init(a):
    pub = json.loads(Path(a.root_pub).read_text())
    state = str(Path(a.device).with_suffix(".state.json"))
    Path(a.device).write_text(json.dumps({**pub, "policy": a.policy,
                                          "device_class": a.device_class, "state": state}))
    MonotonicStorage(Path(state))._flush()
    print(f"objet initialisé, politique {mask_name(a.policy)} -> {a.device}")


def cmd_install(a):
    dev = _load_device(a.device)
    try:
        res = dev.install(Path(a.image).read_bytes())
    except SecureBootError as e:
        print(f"REFUSÉ [{type(e).__name__}] {e}")
        return 1
    print(f"ACCEPTÉ : version {res.version}, compteur monotone = {dev.storage.min_version}")
    return 0


def cmd_apply_crl(a):
    dev = _load_device(a.device)
    try:
        n = dev.apply_crl(Path(a.crl).read_bytes())
    except SecureBootError as e:
        print(f"REFUSÉ [{type(e).__name__}] {e}")
        return 1
    print(f"CRL n°{n} appliquée ; clés révoquées : {len(dev.storage.revoked)}")
    return 0


def cmd_status(a):
    dev = _load_device(a.device)
    s = dev.storage
    print(f"politique {mask_name(dev.policy)} | version min {s.min_version} | "
          f"CRL n°{s.crl_number} | {len(s.revoked)} clé(s) révoquée(s)")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="secureboot_pq")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("root-init"); s.set_defaults(f=cmd_root_init)
    s.add_argument("--algs", type=parse_algs, default=Alg.ED25519 | Alg.MLDSA65)
    s.add_argument("--out", default="root.json"); s.add_argument("--pub", default="root_pub.json")

    s = sub.add_parser("keygen"); s.set_defaults(f=cmd_keygen)
    s.add_argument("--root", required=True); s.add_argument("--alg", type=parse_algs, required=True)
    s.add_argument("--out", required=True)

    s = sub.add_parser("sign"); s.set_defaults(f=cmd_sign)
    s.add_argument("--key", action="append", required=True)
    s.add_argument("--version", type=int, required=True)
    s.add_argument("--device-class", type=int, default=1)
    s.add_argument("--in", dest="input", required=True); s.add_argument("--out", required=True)

    s = sub.add_parser("revoke"); s.set_defaults(f=cmd_revoke)
    s.add_argument("--root", required=True); s.add_argument("--number", type=int, required=True)
    s.add_argument("--key-id", action="append", default=[]); s.add_argument("--out", required=True)

    s = sub.add_parser("inspect"); s.set_defaults(f=cmd_inspect); s.add_argument("image")

    s = sub.add_parser("device-init"); s.set_defaults(f=cmd_device_init)
    s.add_argument("--root-pub", required=True); s.add_argument("--device", required=True)
    s.add_argument("--policy", type=parse_algs, default=Alg.ED25519 | Alg.MLDSA65)
    s.add_argument("--device-class", type=int, default=1)

    s = sub.add_parser("install"); s.set_defaults(f=cmd_install)
    s.add_argument("--device", required=True); s.add_argument("image")

    s = sub.add_parser("apply-crl"); s.set_defaults(f=cmd_apply_crl)
    s.add_argument("--device", required=True); s.add_argument("crl")

    s = sub.add_parser("status"); s.set_defaults(f=cmd_status)
    s.add_argument("--device", required=True)

    a = p.parse_args(argv)
    return a.f(a) or 0


if __name__ == "__main__":
    sys.exit(main())
