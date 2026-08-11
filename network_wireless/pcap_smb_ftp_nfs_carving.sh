#!/bin/bash
# pcap_smb_ftp_nfs_carving.sh
#
# Contexte : pcap mêlant trafic SMB, FTP et NFS. Objectif :
# extraire tous les fichiers transférés (données sensibles dissimulées dans
# un PDF, une capture d'écran PNG, et une vidéo MP4).
#
# tshark sait exporter nativement les objets SMB/HTTP/FTP-DATA, mais le
# trafic NFS (READ) doit être reconstruit manuellement à partir des réponses
# READ successives (pas d'export natif équivalent).
#
# Usage:
#   ./pcap_smb_ftp_nfs_carving.sh capture.pcap

set -euo pipefail

PCAP="${1:?Usage: $0 <capture.pcap>}"
OUTDIR="./extracted_objects"
mkdir -p "${OUTDIR}/smb" "${OUTDIR}/ftp"

echo "[*] Aperçu des protocoles présents :"
tshark -r "${PCAP}" -q -z io,phs 2>/dev/null

echo ""
echo "[*] Extraction des objets SMB..."
tshark -r "${PCAP}" --export-objects smb,"${OUTDIR}/smb" 2>/dev/null
ls -la "${OUTDIR}/smb"

echo ""
echo "[*] Extraction des objets FTP-DATA..."
tshark -r "${PCAP}" --export-objects ftp-data,"${OUTDIR}/ftp" 2>/dev/null
ls -la "${OUTDIR}/ftp"

echo ""
echo "[*] Reconstruction manuelle du trafic NFS (READ)..."
python3 - "${PCAP}" "${OUTDIR}" << 'PYEOF'
import sys
import subprocess
import json

pcap, outdir = sys.argv[1], sys.argv[2]

# Récupère les réponses NFS READ avec leur offset et données (hex)
cmd = [
    "tshark", "-r", pcap, "-Y", "nfs.procedure_v3 == 6 && nfs.status == 0",
    "-T", "json", "-e", "nfs.offset3", "-e", "nfs.data",
]
result = subprocess.run(cmd, capture_output=True, text=True)
try:
    records = json.loads(result.stdout)
except json.JSONDecodeError:
    print("[-] Aucune réponse NFS READ trouvée ou tshark indisponible.")
    sys.exit(0)

chunks = {}
for rec in records:
    layers = rec.get("_source", {}).get("layers", {})
    offset = layers.get("nfs.offset3")
    data_hex = layers.get("nfs.data")
    if offset is None or data_hex is None:
        continue
    offset = int(offset[0]) if isinstance(offset, list) else int(offset)
    data_hex = data_hex[0] if isinstance(data_hex, list) else data_hex
    chunks[offset] = bytes.fromhex(data_hex.replace(":", ""))

if chunks:
    full_data = b"".join(chunks[off] for off in sorted(chunks))
    out_path = f"{outdir}/nfs_reconstructed.bin"
    with open(out_path, "wb") as f:
        f.write(full_data)
    print(f"[+] Fichier NFS reconstruit : {out_path} ({len(full_data)} octets)")
    print("    Identifier le type avec `file` puis renommer/adapter l'extension.")
else:
    print("[-] Aucun chunk NFS exploitable trouvé.")
PYEOF

echo ""
echo "[+] Terminé. Vérifier les fichiers dans ${OUTDIR}/ avec la commande 'file'."
