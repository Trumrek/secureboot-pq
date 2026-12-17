"""Mesures : tailles, temps, budget microcontrôleur, taux de réussite des attaques, parc.

Usage : python benchmarks/bench.py [--quick]
Sorties : benchmarks/results/*.csv, results.json, docs/figures/*.png

Avertissement de méthode : dilithium-py et pyhsslms sont en Python pur,
Ed25519 passe par OpenSSL (C). Les temps ABSOLUS ne sont donc pas comparables
entre familles ni transposables à un microcontrôleur ; on les donne pour
l'ordre de grandeur relatif entre paramètres d'une même implémentation.
Les tailles, elles, sont exactes et indépendantes de l'implémentation.
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import random
import statistics
import struct
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "attacks"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from secureboot_pq import (  # noqa: E402
    Alg, Bootloader, RootAuthority, SecureBootError, SigningKey, build_image, mask_name, scheme,
)
from secureboot_pq.fleet import Fleet, FleetParams  # noqa: E402
from secureboot_pq.formats import Header  # noqa: E402
from secureboot_pq.naive import NaiveBootloader, naive_sign  # noqa: E402
from rollback_attack import forge_version  # noqa: E402

RES = ROOT_DIR / "benchmarks" / "results"
FIG = ROOT_DIR / "docs" / "figures"
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({
    "font.size": 10, "axes.edgecolor": TEXT2, "axes.labelcolor": TEXT,
    "xtick.color": TEXT2, "ytick.color": TEXT2, "axes.spines.top": False,
    "axes.spines.right": False, "axes.grid": True, "grid.color": GRID,
    "grid.linewidth": 0.8, "axes.axisbelow": True, "figure.dpi": 150,
})


def timeit(fn, n):
    out = []
    for _ in range(n):
        t = time.perf_counter(); fn(); out.append(time.perf_counter() - t)
    return statistics.median(out) * 1000  # ms


# ------------------------------------------------------------------ 1. primitives
def bench_primitives(quick):
    rows = []
    n = {Alg.ED25519: 300, Alg.MLDSA44: 30, Alg.MLDSA65: 30, Alg.LMS: 30}
    for alg in [Alg.ED25519, Alg.MLDSA44, Alg.MLDSA65, Alg.LMS]:
        s = scheme(alg)
        reps = max(3, n[alg] // (5 if quick else 1))
        kg_reps = 1 if alg == Alg.LMS else reps
        t_kg = timeit(s.keygen, kg_reps)
        pk, sk = s.keygen()
        msg = b"\x00" * 48
        state = {"sk": sk}

        def do_sign():
            sig, state["sk"] = s.sign(state["sk"], msg)
            return sig
        t_sign = timeit(do_sign, reps)
        sig = do_sign()
        t_ver = timeit(lambda: s.verify(pk, msg, sig), reps)
        rows.append({"algorithme": s.name, "pk_octets": len(pk), "sk_octets": len(sk),
                     "sig_octets": len(sig), "keygen_ms": round(t_kg, 3),
                     "sign_ms": round(t_sign, 3), "verify_ms": round(t_ver, 3),
                     "implementation": "OpenSSL (C)" if alg == Alg.ED25519 else "Python pur",
                     "a_etat": s.stateful})
        print(f"  {s.name:20s} pk={len(pk):5d} sig={len(sig):5d} "
              f"kg={t_kg:9.3f} sign={t_sign:8.3f} verify={t_ver:7.3f} ms")
    return rows


# ------------------------------------------------------------------ 2. politiques / images
POLICIES = [Alg.ED25519, Alg.MLDSA44, Alg.MLDSA65, Alg.LMS,
            Alg.ED25519 | Alg.MLDSA44, Alg.ED25519 | Alg.MLDSA65]


def bench_policies(root, quick):
    fw = bytes(random.Random(0).randbytes(64 * 1024))
    rows = []
    for pol in POLICIES:
        signers = [SigningKey.create(root, a) for a in Alg if a & pol]
        img = build_image(fw, 1, signers).pack()
        dev = Bootloader(root.public_keys(), pol)
        t = timeit(lambda: dev.verify(img), 3 if quick else 10)
        cert_bytes = sum(len(s.cert.pack()) + 4 for s in signers)
        sig_bytes = sum(len(x.value) + 11 for x in build_image(fw, 1, signers).sigs.sigs) + 1
        rows.append({"politique": mask_name(pol), "surcout_image_octets": len(img) - len(fw),
                     "entete": Header.SIZE, "certificats": cert_bytes + 1,
                     "signatures": sig_bytes, "verif_image_complete_ms": round(t, 2)})
        print(f"  {mask_name(pol):24s} surcoût={len(img)-len(fw):6d} o  vérif={t:8.2f} ms")
    return rows


# ------------------------------------------------------------------ 3. budget MCU
# Mémoire de travail de la VÉRIFICATION sur Cortex-M4, ordres de grandeur :
#  - Ed25519 : ~1,5 Ko de pile (implémentations compactes type Monocypher/c25519) - estimation
#  - ML-DSA : implémentations « low-stack » : vérification <= 8 Ko de RAM, tampon de
#    signature inclus (IACR ePrint 2026/635) -> on compte 8 Ko, pk en flash.
#  - LMS : un état SHA-256 + un nœud : < 1 Ko - estimation.
WORK_RAM = {Alg.ED25519: 1536, Alg.MLDSA44: 8192, Alg.MLDSA65: 8192, Alg.LMS: 1024}
RAM, FLASH = 64 * 1024, 256 * 1024
BOOTLOADER_CODE = {Alg.ED25519: 8 * 1024, Alg.MLDSA44: 12 * 1024, Alg.MLDSA65: 12 * 1024,
                   Alg.LMS: 4 * 1024}  # code de vérification, estimation (ROM des libs compactes)


def budget(prim_rows, pol_rows, root):
    by_name = {r["algorithme"]: r for r in prim_rows}
    rows = []
    for pol, pr in zip(POLICIES, pol_rows):
        algs = [a for a in Alg if a & pol]
        # RAM : vérifications successives -> le max, + tampon d'en-tête + contexte SHA-256.
        ram = max(WORK_RAM[a] for a in algs) + Header.SIZE + 256
        # Flash : code de vérif + clés racine en ROM (des mêmes familles) + 2 emplacements A/B.
        root_pk = sum(by_name[scheme(a).name]["pk_octets"] for a in algs)
        code = sum(BOOTLOADER_CODE[a] for a in algs) + 8 * 1024  # + chargeur et SHA-256
        slot = (FLASH - code - root_pk) // 2
        rows.append({"politique": mask_name(pol), "ram_verif_estimee_octets": ram,
                     "ram_ok_64k": ram <= RAM, "flash_chargeur_octets": code + root_pk,
                     "racine_rom_octets": root_pk, "emplacement_AB_octets": slot,
                     "metadonnees_image_octets": pr["surcout_image_octets"],
                     "part_metadonnees_pct": round(100 * pr["surcout_image_octets"] / slot, 2),
                     "flash_ok_256k": slot > 64 * 1024})
    return rows


# ------------------------------------------------------------------ 4. taux de réussite des attaques
def bench_attacks(root, trials):
    rng = random.Random(42)
    k = [SigningKey.create(root, Alg.ED25519), SigningKey.create(root, Alg.MLDSA65)]
    pk, sk = scheme(Alg.ED25519).keygen()
    out = {"rollback": {}, "tamper": {}}
    naive_ok = fixed_ok = 0
    v1_fixed = build_image(b"FW v1 vuln" + bytes(100), 1, k).pack()
    v2_fixed = build_image(b"FW v2" + bytes(100), 2, k).pack()
    for _ in range(trials):
        cur = rng.randint(2, 1000)
        forged = rng.randint(cur, 2**32 - 1)
        nd = NaiveBootloader(pk); nd.storage.min_version = cur
        try:
            nd.install(forge_version(naive_sign(b"FW v1 vuln" + bytes(100), 1, sk), forged))
            naive_ok += 1
        except SecureBootError:
            pass
        fd = Bootloader(root.public_keys(), Alg.ED25519 | Alg.MLDSA65)
        fd.install(v2_fixed); fd.storage.min_version = cur
        try:
            fd.install(forge_version(v1_fixed, forged)); fixed_ok += 1
        except SecureBootError:
            pass
    out["rollback"] = {"essais": trials, "naive_reussite_pct": 100 * naive_ok / trials,
                       "corrigee_reussite_pct": 100 * fixed_ok / trials}

    # Altération aléatoire d'un octet dans chaque zone de l'image (chaîne naïve vs corrigée)
    naive_img = naive_sign(b"FW" + bytes(200), 1, sk)
    zones_fixed = {"en-tête": (0, Header.SIZE), "contenu": (Header.SIZE, Header.SIZE + 107),
                   "certificats+signatures": (Header.SIZE + 107, len(v1_fixed))}
    zones_naive = {"en-tête": (0, Header.SIZE), "contenu": (Header.SIZE, Header.SIZE + 202),
                   "certificats+signatures": (Header.SIZE + 202, len(naive_img))}
    tamper = []
    for zone in zones_fixed:
        acc_n = acc_f = 0
        for _ in range(trials):
            a, b = zones_naive[zone]; i = rng.randrange(a, b)
            raw = bytearray(naive_img); raw[i] ^= rng.randint(1, 255)
            try:
                NaiveBootloader(pk).install(bytes(raw)); acc_n += 1
            except SecureBootError:
                pass
            a, b = zones_fixed[zone]; i = rng.randrange(a, b)
            raw = bytearray(v1_fixed); raw[i] ^= rng.randint(1, 255)
            try:
                Bootloader(root.public_keys(), Alg.ED25519 | Alg.MLDSA65).install(bytes(raw))
                acc_f += 1
            except SecureBootError:
                pass
        tamper.append({"zone": zone, "essais": trials,
                       "naive_acceptee_pct": round(100 * acc_n / trials, 1),
                       "corrigee_acceptee_pct": round(100 * acc_f / trials, 1)})
    out["tamper"] = tamper
    print(f"  retour arrière : naïve {out['rollback']['naive_reussite_pct']:.0f} % / "
          f"corrigée {out['rollback']['corrigee_reussite_pct']:.0f} % sur {trials} essais")
    for t in tamper:
        print(f"  altération {t['zone']:24s} naïve {t['naive_acceptee_pct']:5.1f} % "
              f"corrigée {t['corrigee_acceptee_pct']:5.1f} %")
    return out


# ------------------------------------------------------------------ 5. parc
FLEET_SCENARIOS = [(None, "sans révocation", ORANGE), (2, "révocation à J+2", BLUE),
                   (5, "révocation à J+5", AQUA), (20, "révocation à J+20", YELLOW)]


def bench_fleet(root, quick):
    n = 300 if quick else 1000
    res = {}
    for delay, label, _ in FLEET_SCENARIOS:
        r = Fleet(FleetParams(n=n, detection_delay=delay), root=root).run()
        res[label] = r
        print(f"  {label:20s} compromis J90 = {100*r.compromised[-1]:5.1f} %  "
              f"attaques refusées = {r.refused_attacks}")
    return res


# ------------------------------------------------------------------ figures
def fig_sizes(prim):
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    names = [r["algorithme"].replace("LMS-SHA256-H10-W4", "LMS H10/W4") for r in prim]
    for ax, key, title in [(axes[0], "pk_octets", "Clé publique"),
                           (axes[1], "sig_octets", "Signature")]:
        vals = [r[key] for r in prim]
        bars = ax.bar(names, vals, color=BLUE, width=0.55)
        ax.set_yscale("log"); ax.set_title(f"{title} (octets, échelle log)", color=TEXT, fontsize=10)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v * 1.15, f"{v}", ha="center", color=TEXT, fontsize=9)
        ax.set_ylim(10, max(vals) * 4); ax.grid(axis="x", visible=False)
        ax.tick_params(axis="x", labelsize=8.5)
    fig.tight_layout(); fig.savefig(FIG / "tailles.png"); plt.close(fig)


def fig_overhead(pol, bud):
    fig, ax = plt.subplots(figsize=(8, 3.6))
    names = [r["politique"] for r in pol]
    vals = [r["surcout_image_octets"] / 1024 for r in pol]
    bars = ax.barh(names, vals, color=BLUE, height=0.55)
    for b, v, bd in zip(bars, vals, bud):
        ax.text(v + 0.2, b.get_y() + b.get_height() / 2,
                f"{v:.1f} Ko  ({bd['part_metadonnees_pct']} % d'un emplacement A/B)",
                va="center", color=TEXT, fontsize=8.5)
    ax.set_xlabel("Surcoût par image : en-tête + certificats + signatures (Ko)")
    ax.invert_yaxis(); ax.set_xlim(0, max(vals) * 1.9); ax.grid(axis="y", visible=False)
    fig.tight_layout(); fig.savefig(FIG / "surcout_image.png"); plt.close(fig)


def fig_verify(prim):
    fig, ax = plt.subplots(figsize=(7, 3.2))
    names = [r["algorithme"].replace("LMS-SHA256-H10-W4", "LMS H10/W4") for r in prim]
    vals = [r["verify_ms"] for r in prim]
    bars = ax.bar(names, vals, color=BLUE, width=0.55)
    for b, v, r in zip(bars, vals, prim):
        ax.text(b.get_x() + b.get_width() / 2, v * 1.05 + 0.05, f"{v:.2f} ms\n{r['implementation']}",
                ha="center", color=TEXT, fontsize=8)
    ax.set_ylabel("Vérification, médiane (ms)"); ax.set_ylim(0, max(vals) * 1.45)
    ax.grid(axis="x", visible=False)
    fig.tight_layout(); fig.savefig(FIG / "temps_verification.png"); plt.close(fig)


def fig_fleet(fleet):
    fig, ax = plt.subplots(figsize=(8, 3.8))
    for (delay, label, color) in FLEET_SCENARIOS:
        r = fleet[label]
        y = [100 * v for v in r.compromised]
        ax.plot(range(len(y)), y, color=color, linewidth=2)
        ax.text(len(y) + 0.8, y[-1], f"{label} ({y[-1]:.1f} %)", color=TEXT, va="center", fontsize=8.5)
    ax.axvline(10, color=TEXT2, linewidth=1, linestyle=":")
    ax.text(10.5, ax.get_ylim()[1] * 0.95, "fuite des clés (J10)", color=TEXT2, fontsize=8.5, va="top")
    ax.set_xlabel("Jour"); ax.set_ylabel("Objets compromis (%)")
    ax.set_xlim(0, 125); ax.grid(axis="x", visible=False)
    fig.tight_layout(); fig.savefig(FIG / "parc_compromis.png"); plt.close(fig)


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    RES.mkdir(parents=True, exist_ok=True); FIG.mkdir(parents=True, exist_ok=True)
    root = RootAuthority.generate()
    print("[1] primitives"); prim = bench_primitives(a.quick)
    print("[2] politiques"); pol = bench_policies(root, a.quick)
    print("[3] budget MCU"); bud = budget(prim, pol, root)
    for b in bud:
        print(f"  {b['politique']:24s} RAM≈{b['ram_verif_estimee_octets']:6d} o "
              f"flash chargeur≈{b['flash_chargeur_octets']:6d} o emplacement={b['emplacement_AB_octets']}")
    print("[4] attaques"); att = bench_attacks(root, 50 if a.quick else 200)
    print("[5] parc"); fleet = bench_fleet(root, a.quick)

    write_csv(RES / "primitives.csv", prim); write_csv(RES / "politiques.csv", pol)
    write_csv(RES / "budget_mcu.csv", bud); write_csv(RES / "alteration.csv", att["tamper"])
    fleet_rows = [{"jour": d, **{lab: round(100 * fleet[lab].compromised[d], 2)
                                 for _, lab, _ in FLEET_SCENARIOS}}
                  for d in range(len(next(iter(fleet.values())).compromised))]
    write_csv(RES / "parc_compromis.csv", fleet_rows)
    summary = {"machine": f"{platform.machine()} / Python {platform.python_version()}",
               "primitives": prim, "politiques": pol, "budget": bud, "attaques": att,
               "parc": {lab: {"compromis_final_pct": round(100 * r.compromised[-1], 2),
                              "revoques_final_pct": round(100 * r.revoked[-1], 2),
                              "v3_final_pct": round(100 * r.on_v3[-1], 2),
                              "attaques_acceptees": r.accepted_attacks,
                              "attaques_refusees": r.refused_attacks}
                        for lab, r in fleet.items()}}
    (RES / "results.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False))
    fig_sizes(prim); fig_overhead(pol, bud); fig_verify(prim); fig_fleet(fleet)
    print(f"résultats -> {RES}\nfigures -> {FIG}")


if __name__ == "__main__":
    main()
