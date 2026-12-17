#!/usr/bin/env bash
# Démonstration complète en ligne de commande (soutenance).
# Usage : ./demo.sh          (crée un dossier demo/ à la racine du dépôt)
#         PAUSE=1 ./demo.sh  (attend Entrée avant chaque étape : pratique pour un enregistrement vidéo)
set -u
cd "$(dirname "$0")"
REPO=$(pwd)
rm -rf "$REPO/demo" && mkdir -p "$REPO/demo" && cd "$REPO/demo"
export PYTHONPATH="$REPO"
P="python3 -m secureboot_pq"
step() {
  if [ "${PAUSE:-0}" = "1" ]; then read -r -p $'\n[Entrée pour continuer] ' _; fi
  printf '\n\033[1m### %s\033[0m\n' "$*"
}

step "Constructeur : racine hors ligne (Ed25519 + ML-DSA-65) et clés de signature"
$P root-init --out root.json --pub root_pub.json
$P keygen --root root.json --alg ed25519 --out k_ed.json
$P keygen --root root.json --alg mldsa65 --out k_ml.json

step "Constructeur : deux versions du firmware, doublement signées"
head -c 32768 /dev/urandom > fw_v1.bin
head -c 32768 /dev/urandom > fw_v2.bin
$P sign --key k_ed.json --key k_ml.json --version 1 --in fw_v1.bin --out v1.sbpq
$P sign --key k_ed.json --key k_ml.json --version 2 --in fw_v2.bin --out v2.sbpq
$P inspect v2.sbpq

step "Objet : politique « Ed25519 ET ML-DSA-65 »"
$P device-init --root-pub root_pub.json --device dev.json
$P install --device dev.json v1.sbpq
$P install --device dev.json v2.sbpq

step "Anti-retour : rejeu de la v1, correctement signée"
$P install --device dev.json v1.sbpq

step "Attaque : en-tête de la v1 réécrit (version 1 -> 99)"
python3 - <<'EOF'
import struct
raw = open("v1.sbpq", "rb").read()
open("v1_forged.sbpq", "wb").write(raw[:8] + struct.pack(">I", 99) + raw[12:])
EOF
$P install --device dev.json v1_forged.sbpq

step "Repli : image signée Ed25519 seulement"
$P sign --key k_ed.json --version 3 --in fw_v2.bin --out v3_ed_only.sbpq
$P install --device dev.json v3_ed_only.sbpq

step "Fuite de la clé ML-DSA : révocation par la racine, puis rotation"
KID=$(python3 -c "import json;from secureboot_pq import KeyCert;print(KeyCert.unpack(bytes.fromhex(json.load(open('k_ml.json'))['cert'])).key_id.hex())")
$P revoke --root root.json --number 1 --key-id "$KID" --out crl1.bin
$P apply-crl --device dev.json crl1.bin
$P sign --key k_ed.json --key k_ml.json --version 3 --in fw_v2.bin --out v3_leaked.sbpq
$P install --device dev.json v3_leaked.sbpq
$P keygen --root root.json --alg mldsa65 --out k_ml2.json
$P sign --key k_ed.json --key k_ml2.json --version 3 --in fw_v2.bin --out v3.sbpq
$P install --device dev.json v3.sbpq
$P apply-crl --device dev.json crl1.bin
$P status --device dev.json

step "Chaîne naïve vs corrigée (script d'attaque)"
python3 "$REPO/attacks/rollback_attack.py"
