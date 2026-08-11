#!/bin/bash
# usb_image_carving_foremost_exif.sh
#
# Contexte : image disque FAT16 d'une clé USB (fournie dans une
# archive .tar). Objectif : identifier le propriétaire de la clé. Un fichier
# PNG avait été supprimé du système de fichiers (invisible via `mdir`/mtools)
# mais restait récupérable par file carving. Les métadonnées XMP/EXIF du PNG
# récupéré (champ "Creator") permettaient de l'identifier.
#
# Chaîne d'outils : tar -> file -> foremost (carving) -> exiftool (métadonnées)
#
# Usage:
#   ./usb_image_carving_foremost_exif.sh cle_usb.tar

set -euo pipefail

ARCHIVE="${1:?Usage: $0 <archive.tar>}"
WORKDIR="$(mktemp -d)"
OUTDIR="${WORKDIR}/carved"

echo "[*] Extraction de l'archive..."
tar -xvf "${ARCHIVE}" -C "${WORKDIR}"

IMG_FILE="$(find "${WORKDIR}" -maxdepth 1 -type f \( -iname '*.img' -o -iname '*.dd' -o -iname '*.raw' \) | head -1)"
if [[ -z "${IMG_FILE}" ]]; then
    echo "[-] Aucune image disque trouvée dans l'archive, listing :"
    find "${WORKDIR}" -maxdepth 1 -type f
    exit 1
fi

echo "[*] Image disque : ${IMG_FILE}"
file "${IMG_FILE}"

echo "[*] Contenu visible (mdir, si FAT) :"
mdir -i "${IMG_FILE}" 2>/dev/null || echo "  (mdir indisponible ou pas de FAT visible)"

echo "[*] Carving des fichiers supprimés avec foremost..."
mkdir -p "${OUTDIR}"
foremost -i "${IMG_FILE}" -o "${OUTDIR}"

echo "[*] Fichiers PNG récupérés :"
find "${OUTDIR}" -iname '*.png'

echo "[*] Extraction des métadonnées EXIF/XMP (champ Creator notamment) :"
find "${OUTDIR}" -iname '*.png' -exec exiftool {} \;

echo "[+] Terminé. Fichiers dans ${OUTDIR}"
