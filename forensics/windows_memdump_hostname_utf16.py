#!/usr/bin/env python3
"""
windows_memdump_hostname_utf16.py

Contexte : dump mémoire brut (RAW) d'une machine Windows,
objectif : retrouver le nom de la machine sans Volatility (pas de table de
symboles ISF disponible pour la version noyau exacte).

Technique : la ruche de registre HKLM\\SYSTEM\\...\\ComputerName\\ComputerName
est encodée en UTF-16LE et souvent présente en clair dans le heap/pagefile
mappé en mémoire. On scanne le dump à la recherche du motif de clé de
registre et on lit la valeur adjacente.

Usage:
    python3 windows_memdump_hostname_utf16.py memory.raw
"""
import re
import sys


def find_computername(dump_path: str):
    with open(dump_path, "rb") as f:
        data = f.read()

    # Le nom de la clé de registre en UTF-16LE
    needle = "ComputerName".encode("utf-16-le")
    candidates = []

    for m in re.finditer(re.escape(needle), data):
        # On regarde un peu après la clé pour trouver la valeur associée
        window = data[m.end():m.end() + 200]
        # Les valeurs de type hostname Windows ressemblent à
        # WIN-XXXXXXXXXXXX en UTF-16LE (ASCII étendu avec 0x00 entre chaque char)
        match = re.search(rb"(?:[A-Z0-9]\x00){6,20}", window)
        if match:
            raw = match.group(0)
            try:
                hostname = raw.decode("utf-16-le").rstrip("\x00")
                if hostname and hostname.isascii():
                    candidates.append(hostname)
            except UnicodeDecodeError:
                continue

    return candidates


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <dump.raw>", file=sys.stderr)
        sys.exit(1)

    results = find_computername(sys.argv[1])
    if results:
        # Le hostname le plus fréquent est généralement le bon
        from collections import Counter
        counts = Counter(results)
        print("[*] Candidats trouvés (par fréquence) :")
        for name, count in counts.most_common(10):
            print(f"    {name}  (x{count})")
        print(f"\n[+] Hostname le plus probable : {counts.most_common(1)[0][0]}")
    else:
        print("[-] Aucun hostname UTF-16LE trouvé avec ce motif.")
