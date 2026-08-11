#!/usr/bin/env python3
"""
dns_exfiltration_png_rebuild.py

Contexte : pcap composé à 100% de requêtes DNS vers un domaine
suspect (ex: jz-n-bs.local). Chaque sous-domaine encode en hexadécimal un
fragment d'un fichier exfiltré. Objectif : reconstruire le fichier binaire
(ici une image PNG) et lire le flag qu'elle contient.

Étape préalable (tshark) :
    tshark -r capture.pcap -Y "dns.flags.response == 0" \
        -T fields -e dns.qry.name > dns_queries.txt

Méthode : chaque requête DNS a un en-tête de 9 octets (18 caractères hex)
avant les données utiles. La bonne longueur d'en-tête a été déterminée
empiriquement en testant plusieurs valeurs (16 à 26) jusqu'à retrouver
simultanément le magic PNG (89504e47) et le marqueur de fin IEND+CRC
(49454e44ae426082) dans le flux reconstruit.

Usage:
    python3 dns_exfiltration_png_rebuild.py dns_queries.txt output.png
"""
import sys

PNG_MAGIC = "89504e47"
PNG_IEND = "49454e44ae426082"

# Déterminé empiriquement pour ce challenge (9 octets = 18 caractères hex).
# À réajuster (tester 16..26) si le flux reconstruit ne contient pas
# PNG_MAGIC / PNG_IEND.
HEADER_HEX_LEN = 18


def rebuild_binary_from_dns(queries_path: str, output_path: str, domain_suffix: str = None):
    with open(queries_path) as f:
        queries = [line.strip() for line in f if line.strip()]

    all_hex = ""
    for q in queries:
        if domain_suffix:
            q = q.replace(f".{domain_suffix}", "").rstrip(".")
        clean = q.replace(".", "")  # retire les séparateurs de labels DNS
        # Retire l'en-tête (checksum/index de paquet) présent sur chaque requête
        all_hex += clean[HEADER_HEX_LEN:]

    start = all_hex.find(PNG_MAGIC)
    end = all_hex.find(PNG_IEND)
    if start == -1 or end == -1:
        print("[-] Magic PNG ou marqueur IEND introuvable — ajuster HEADER_HEX_LEN.",
              file=sys.stderr)
        sys.exit(1)

    end += len(PNG_IEND)
    png_hex = all_hex[start:end]
    png_bytes = bytes.fromhex(png_hex)

    with open(output_path, "wb") as out:
        out.write(png_bytes)

    print(f"[+] Fichier reconstruit : {output_path} ({len(png_bytes)} octets)")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <dns_queries.txt> <output.png> [domaine_suffixe]",
              file=sys.stderr)
        sys.exit(1)

    domain = sys.argv[3] if len(sys.argv) > 3 else None
    rebuild_binary_from_dns(sys.argv[1], sys.argv[2], domain)
