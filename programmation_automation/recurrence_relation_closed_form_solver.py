#!/usr/bin/env python3
"""
recurrence_relation_closed_form_solver.py

Contexte (challenge programmation) — le serveur fournit U0, A, B, N
et attend U(N) où U(n+1) = U(n) + A + B*n, avec une contrainte de temps très
stricte (< 2 secondes) et des valeurs qui se régénèrent à chaque connexion.

Point clé : il ne faut PAS boucler N fois côté client (trop lent pour du
gros N) mais utiliser la forme close :

    U(N) = U0 + A*N + B*N*(N-1)/2

Tout doit se faire dans UNE SEULE session HTTP/TCP (les valeurs changent
si on rouvre une connexion).

Usage:
    pip install requests   # si l'échange se fait en HTTP
    python3 recurrence_relation_closed_form_solver.py <url_du_challenge>
"""
import re
import sys
import time

import requests


def compute_closed_form(u0: int, a: int, b: int, n: int) -> int:
    return u0 + a * n + b * n * (n - 1) // 2


def solve_challenge(url: str):
    session = requests.Session()
    start = time.time()

    page = session.get(url)
    text = page.text

    # Adapter les regex selon le format exact affiché par le challenge
    u0 = int(re.search(r"U0\s*=\s*(-?\d+)", text).group(1))
    a = int(re.search(r"A\s*=\s*(-?\d+)", text).group(1))
    b = int(re.search(r"B\s*=\s*(-?\d+)", text).group(1))
    n = int(re.search(r"N\s*=\s*(-?\d+)", text).group(1))

    result = compute_closed_form(u0, a, b, n)

    response = session.post(url, data={"answer": str(result)})
    elapsed_ms = (time.time() - start) * 1000

    print(f"[*] U0={u0} A={a} B={b} N={n} -> U(N)={result}")
    print(f"[*] Temps total : {elapsed_ms:.1f} ms")
    print(f"[+] Réponse serveur : {response.text[:300]}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <url_du_challenge>", file=sys.stderr)
        sys.exit(1)

    solve_challenge(sys.argv[1])
