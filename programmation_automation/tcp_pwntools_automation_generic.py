#!/usr/bin/env python3
"""
tcp_pwntools_automation_generic.py

Contexte (série de challenges "programmation" sur ports TCP
dédiés) — squelette générique réutilisé pour automatiser des échanges TCP
où le serveur pose une suite de questions/calculs/encodages en boucle et
attend une réponse rapide (souvent < quelques secondes par round).

Challenges couverts par ce patron :
  - Calcul mathématique simple (port 52002)
  - ROT13 (port 52021)
  - Décodage zlib + base64 multi-rounds (port 52022)
  - Décodage base64 simple (port 52023)
  - Décodeur multi-encodages 100 rounds : morse/hex/base32/base64/base85
    (port 52017) -> voir multi_encoding_100_round_decoder.py
  - Résolution d'équation polynomiale sur 25 rounds (port 52018)

Usage:
    pip install pwntools
    python3 tcp_pwntools_automation_generic.py <host> <port>
"""
import sys

from pwn import remote


def solve_round(question: str) -> str:
    """
    À adapter selon le challenge : c'est ici que la logique métier
    (ROT13, base64, calcul, etc.) doit transformer la question reçue en
    réponse attendue par le serveur.
    """
    raise NotImplementedError("Brancher ici la logique de décodage spécifique au challenge.")


def run(host: str, port: int, max_rounds: int = 200):
    conn = remote(host, port)
    for round_num in range(max_rounds):
        try:
            line = conn.recvline(timeout=5).decode(errors="replace").strip()
        except EOFError:
            break

        if not line:
            continue

        print(f"[round {round_num}] reçu: {line[:100]}")

        if "flag" in line.lower() or "bravo" in line.lower() or "{" in line:
            print(f"[+] Flag potentiel : {line}")
            break

        try:
            answer = solve_round(line)
        except NotImplementedError as e:
            print(f"[-] {e}")
            break

        conn.sendline(answer.encode())

    conn.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <host> <port>", file=sys.stderr)
        sys.exit(1)

    run(sys.argv[1], int(sys.argv[2]))
