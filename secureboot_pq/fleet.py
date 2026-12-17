"""Extension : rotation et révocation de clés sur un parc simulé (1000 objets).

Modèle (volontairement simple, paramètres dans FleetParams) :
- chaque jour, un objet se connecte au serveur du constructeur avec une
  probabilité qui dépend de son profil (toujours connecté / intermittent /
  rarement connecté). Connecté, il applique d'abord la dernière CRL puis
  la dernière image publiée ;
- au jour `leak_day`, les clés de signature en ligne fuient. Chaque jour,
  l'attaquant atteint chaque objet avec une probabilité `attack_reach`
  (miroir compromis, réseau local, etc.) et lui pousse un firmware
  malveillant signé avec les clés volées ;
- au jour `leak_day + detection_delay`, le constructeur publie une CRL et
  une v3 signée par de nouvelles clés (rotation) ;
- un objet compromis le reste : le firmware malveillant ignore les mises à
  jour. La révocation PROTÈGE les objets sains, elle ne GUÉRIT pas.

Chaque objet exécute le vrai chargeur (Bootloader) : on simule le réseau et le
calendrier, pas la vérification.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from .algorithms import Alg
from .device import Bootloader, SecureBootError
from .vendor import RootAuthority, SigningKey, build_image

POLICY = Alg.ED25519 | Alg.MLDSA65
PROFILES = [  # (proportion, probabilité de connexion quotidienne)
    (0.60, 0.90),
    (0.30, 0.30),
    (0.10, 0.05),
]


@dataclass
class FleetParams:
    n: int = 1000
    days: int = 90
    leak_day: int = 10
    detection_delay: int | None = 5  # None : pas de révocation possible
    attack_reach: float = 0.01
    seed: int = 1


@dataclass
class FleetResult:
    params: FleetParams
    compromised: list[float] = field(default_factory=list)  # fraction par jour
    revoked: list[float] = field(default_factory=list)
    on_v3: list[float] = field(default_factory=list)
    refused_attacks: int = 0
    accepted_attacks: int = 0


class Fleet:
    def __init__(self, params: FleetParams, root: RootAuthority | None = None):
        self.p = params
        self.rng = random.Random(params.seed)
        self.root = root or RootAuthority.generate()
        self.cache: dict = {}
        self.keys = [SigningKey.create(self.root, Alg.ED25519),
                     SigningKey.create(self.root, Alg.MLDSA65)]
        self.devices: list[Bootloader] = []
        self.online_p: list[float] = []
        for i in range(params.n):
            d = Bootloader(self.root.public_keys(), POLICY, verify_cache=self.cache)
            self.devices.append(d)
            r, acc = self.rng.random(), 0.0
            for share, prob in PROFILES:
                acc += share
                if r < acc:
                    self.online_p.append(prob)
                    break
            else:
                self.online_p.append(PROFILES[-1][1])
        self.compromised = [False] * params.n
        # État du serveur constructeur
        self.server_image = build_image(b"FW v2 (legit)" + bytes(64), 2, self.keys).pack()
        self.server_crl: bytes | None = None
        for d in self.devices:  # tout le parc part de la v2
            d.install(self.server_image)
        self.evil = build_image(b"MALWARE" + bytes(64), 3, self.keys).pack()

    def _vendor_response(self) -> None:
        old = self.keys
        self.server_crl = self.root.issue_crl(1, [k.cert.key_id for k in old]).pack()
        self.keys = [SigningKey.create(self.root, Alg.ED25519),
                     SigningKey.create(self.root, Alg.MLDSA65)]
        self.server_image = build_image(b"FW v3 (legit, new keys)" + bytes(64), 3,
                                        self.keys).pack()

    def run(self) -> FleetResult:
        p, res = self.p, FleetResult(self.p)
        response_day = None if p.detection_delay is None else p.leak_day + p.detection_delay
        for day in range(p.days):
            if day == response_day:
                self._vendor_response()
            for i, d in enumerate(self.devices):
                if self.compromised[i]:
                    continue
                if self.rng.random() < self.online_p[i]:
                    if self.server_crl:
                        try:
                            d.apply_crl(self.server_crl)
                        except SecureBootError:
                            pass  # déjà appliquée
                    try:
                        d.install(self.server_image)
                    except SecureBootError:
                        pass
                if day >= p.leak_day and self.rng.random() < p.attack_reach:
                    try:
                        d.install(self.evil)
                        self.compromised[i] = True
                        res.accepted_attacks += 1
                    except SecureBootError:
                        res.refused_attacks += 1
            n = p.n
            res.compromised.append(sum(self.compromised) / n)
            res.revoked.append(sum(d.storage.crl_number >= 1 for d in self.devices) / n)
            res.on_v3.append(sum((not c) and d.active.content.startswith(b"FW v3")
                                 for c, d in zip(self.compromised, self.devices)) / n)
        return res
