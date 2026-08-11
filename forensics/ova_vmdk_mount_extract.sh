#!/bin/bash
# ova_vmdk_mount_extract.sh
#
# Contexte : forensics d'une VM fournie au format .ova.
# Objectif : monter la partition Linux/Windows contenue dans le VMDK et
# lire un fichier sensible sans passer par un
# hyperviseur complet.
#
# Chaîne d'outils : tar (extraction OVA) -> qemu-img (VMDK -> RAW)
#                    -> fdisk (repérer l'offset de partition)
#                    -> mount -o loop,offset=...
#
# Usage:
#   ./ova_vmdk_mount_extract.sh machine.ova /root/.passwd

set -euo pipefail

OVA_FILE="${1:?Usage: $0 <fichier.ova> <chemin_a_lire_dans_la_VM>}"
TARGET_PATH="${2:?Usage: $0 <fichier.ova> <chemin_a_lire_dans_la_VM>}"
WORKDIR="$(mktemp -d)"
MOUNTPOINT="${WORKDIR}/mnt"

echo "[*] Répertoire de travail : ${WORKDIR}"
mkdir -p "${MOUNTPOINT}"

echo "[*] Extraction de l'archive OVA (format TAR)..."
tar -xvf "${OVA_FILE}" -C "${WORKDIR}"

VMDK_FILE="$(find "${WORKDIR}" -maxdepth 1 -iname '*.vmdk' | head -1)"
if [[ -z "${VMDK_FILE}" ]]; then
    echo "[-] Aucun fichier .vmdk trouvé dans l'archive." >&2
    exit 1
fi
echo "[*] VMDK trouvé : ${VMDK_FILE}"

RAW_FILE="${WORKDIR}/disk.img"
echo "[*] Conversion VMDK -> RAW avec qemu-img..."
qemu-img convert -f vmdk -O raw "${VMDK_FILE}" "${RAW_FILE}"

echo "[*] Table de partitions :"
fdisk -l "${RAW_FILE}"

# Le secteur de départ x 512 = offset en octets pour le mount loop.
# Ajuster START_SECTOR selon la sortie fdisk ci-dessus si le calcul
# automatique ne trouve pas la bonne partition Linux.
START_SECTOR="$(fdisk -l "${RAW_FILE}" | awk '/Linux$/ {print $2; exit}')"
if [[ -z "${START_SECTOR}" ]]; then
    echo "[-] Partition Linux non détectée automatiquement — inspecter fdisk -l manuellement." >&2
    exit 1
fi
OFFSET=$(( START_SECTOR * 512 ))
echo "[*] Secteur de départ : ${START_SECTOR} -> offset ${OFFSET} octets"

echo "[*] Montage en loop, lecture seule..."
mount -o loop,ro,offset="${OFFSET}" "${RAW_FILE}" "${MOUNTPOINT}"

echo "[*] Contenu de ${TARGET_PATH} :"
cat "${MOUNTPOINT}${TARGET_PATH}" || echo "[-] Fichier introuvable à ce chemin."

echo "[*] Démontage..."
umount "${MOUNTPOINT}"

echo "[+] Terminé. Fichiers temporaires dans ${WORKDIR} (à nettoyer manuellement)."
