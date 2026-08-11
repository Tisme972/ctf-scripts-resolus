#!/usr/bin/env python3
"""
blind_sqli_timing_password_extract.py

Contexte : logs Apache (access.log) d'une attaque par injection
SQL aveugle temporelle (time-based blind SQLi). Le paramètre `order` contient
une requête SQL encodée en Base64 + URL-encoding, qui exfiltre un mot de
passe bit par bit via des durées de sleep() :

    FIELD(CONCAT(bit1,bit2), '00','01','10','11')
        -> CASE WHEN 1 THEN TRUE   (delta ~0s -> bits "00")
                WHEN 2 THEN sleep(2)  (bits "01")
                WHEN 3 THEN sleep(4)  (bits "10")
                WHEN 4 THEN sleep(6)  (bits "11")

Chaque caractère ASCII (7 bits utiles) nécessite 4 requêtes (3x2 bits + 1 bit
final). Le script parse les timestamps + payloads du log, calcule les deltas
entre requêtes consécutives, et reconstruit le mot de passe.

IMPORTANT (retour d'expérience) : les logs Apache n'ont qu'une résolution à
la seconde. Si plusieurs requêtes tombent dans la même seconde, le delta whole
peut se tromper de +-1s sur le sleep réellement exécuté -> quelques caractères
peuvent être mal reconstruits. Sur ce challenge, la première reconstruction
automatique a été rejetée par la plateforme : 3 des 20 caractères étaient
faux (positions 2, 6 et 14). En cas d'échec partiel, comparer
plusieurs deltas voisins (arrondi) plutôt que de ne garder que le delta brut,
et vérifier systématiquement le flag reconstruit auprès de la plateforme.

Usage:
    python3 blind_sqli_timing_password_extract.py access.log
"""
import base64
import re
import sys
import urllib.parse
from datetime import datetime

LOG_PATTERN = re.compile(
    r'\[(.+?)\] "GET /admin/\?action=membres&order=([^ ]+) HTTP'
)

# Mapping durée de sleep (arrondie) -> paire de bits
SLEEP_TO_BITS = {
    0: (0, 0),
    2: (0, 1),
    4: (1, 0),
    6: (1, 1),
}


def closest_sleep_bucket(delta: float) -> int:
    """Arrondit un delta observé au bucket de sleep le plus proche (0/2/4/6s)."""
    buckets = list(SLEEP_TO_BITS.keys())
    return min(buckets, key=lambda b: abs(b - delta))


def b64_urldecode(encoded: str) -> str:
    decoded_url = urllib.parse.unquote(encoded)
    padding = (4 - len(decoded_url) % 4) % 4
    return base64.b64decode(decoded_url + "=" * padding).decode("utf-8", errors="replace")


def extract_bit_position(sql: str):
    """
    Extrait (position_du_caractere, position_du_bit_de_depart) depuis la
    requête SQL décodée, en gérant les parenthèses imbriquées de
    substring(bin(ascii(substring(password,N,1))),M,1).
    Une regex non-gourmande simple échoue sur les parenthèses imbriquées ;
    on utilise ici une extraction positionnelle explicite des entiers N (position
    caractère) et M (position bit) à partir des deux occurrences de substring().
    """
    positions = re.findall(r"substring\(password,\s*(\d+)\s*,\s*1\)", sql)
    bit_positions = re.findall(r"\),\s*(\d+)\s*,\s*1\)", sql)
    char_pos = int(positions[0]) if positions else None
    bit_pos = int(bit_positions[0]) if bit_positions else None
    return char_pos, bit_pos


def reconstruct_password(log_path: str) -> str:
    with open(log_path) as f:
        lines = f.readlines()

    entries = []
    for line in lines:
        m = LOG_PATTERN.search(line)
        if not m:
            continue
        ts_str, encoded = m.groups()
        ts = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        sql = b64_urldecode(encoded)
        entries.append({"ts": ts, "sql": sql})

    bits_by_char = {}
    for i in range(1, len(entries)):
        delta = (entries[i]["ts"] - entries[i - 1]["ts"]).total_seconds()
        sleep_bucket = closest_sleep_bucket(delta)
        bits = SLEEP_TO_BITS[sleep_bucket]

        char_pos, bit_pos = extract_bit_position(entries[i]["sql"])
        if char_pos is None:
            continue

        bits_by_char.setdefault(char_pos, {})[bit_pos] = bits

    password = ""
    for pos in sorted(bits_by_char):
        full_bits = []
        for start in sorted(bits_by_char[pos]):
            full_bits.extend(bits_by_char[pos][start])
        if len(full_bits) >= 7:
            bin_str = "".join(str(b) for b in full_bits[:7])
            password += chr(int(bin_str, 2))

    return password


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <access.log>", file=sys.stderr)
        sys.exit(1)

    pwd = reconstruct_password(sys.argv[1])
    print(f"[+] Mot de passe reconstruit : {pwd}")
    print("[i] Vérifier le résultat auprès de la plateforme — la résolution")
    print("    à la seconde des logs Apache peut introduire des erreurs ponctuelles.")
