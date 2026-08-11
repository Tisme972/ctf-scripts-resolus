#!/usr/bin/env python3
"""
polynomial_equation_solver_rounds.py

Contexte (challenge programmation, port 52018) — le serveur envoie
une équation polynomiale (coefficients variables) à résoudre pour x à
chaque round, sur 25 rounds consécutifs, avec un timeout serré par round.

Approche : parser les coefficients depuis le texte reçu, construire le
polynôme avec numpy.roots (ou une résolution analytique pour les degrés
1-2), puis renvoyer la racine attendue (généralement entière ou réelle
arrondie selon le format demandé par l'énoncé).

Usage:
    pip install pwntools numpy
    python3 polynomial_equation_solver_rounds.py <host> <port>
"""
import re
import sys

import numpy as np
from pwn import remote


def parse_coefficients(equation_text: str) -> list[float]:
    """
    Exemple de format à adapter selon l'énoncé réel :
    "2x^3 - 5x^2 + 3x - 7 = 0" -> [2, -5, 3, -7]
    Cette regex extrait des paires (coefficient, degré) puis reconstruit
    un vecteur dense de coefficients (du degré le plus haut au plus bas).
    """
    terms = re.findall(r"([+-]?\s*\d*)\s*x(?:\^(\d+))?", equation_text)
    degree_coeff = {}
    max_degree = 0
    for coeff_str, degree_str in terms:
        coeff_str = coeff_str.replace(" ", "")
        if coeff_str in ("", "+"):
            coeff = 1
        elif coeff_str == "-":
            coeff = -1
        else:
            coeff = int(coeff_str)
        degree = int(degree_str) if degree_str else 1
        degree_coeff[degree] = coeff
        max_degree = max(max_degree, degree)

    constant_match = re.search(r"([+-]\s*\d+)\s*=\s*0", equation_text)
    constant = int(constant_match.group(1).replace(" ", "")) if constant_match else 0
    degree_coeff[0] = degree_coeff.get(0, 0) + constant

    return [degree_coeff.get(d, 0) for d in range(max_degree, -1, -1)]


def solve_for_x(coefficients: list[float]) -> float:
    roots = np.roots(coefficients)
    real_roots = [r.real for r in roots if abs(r.imag) < 1e-6]
    # Heuristique : le challenge attend généralement la racine réelle
    # "la plus simple" (entière si possible)
    real_roots.sort(key=lambda r: abs(r - round(r)))
    return round(real_roots[0], 4) if real_roots else None


def run(host: str, port: int, max_rounds: int = 30):
    conn = remote(host, port)
    for round_num in range(max_rounds):
        try:
            line = conn.recvline(timeout=5).decode(errors="replace").strip()
        except EOFError:
            break
        if not line:
            continue

        print(f"[round {round_num}] reçu: {line[:100]}")
        if "flag" in line.lower() or "{" in line:
            print(f"[+] Flag potentiel : {line}")
            break

        coeffs = parse_coefficients(line)
        x = solve_for_x(coeffs)
        print(f"           coefficients={coeffs} -> x={x}")
        conn.sendline(str(x).encode())

    conn.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <host> <port>", file=sys.stderr)
        sys.exit(1)
    run(sys.argv[1], int(sys.argv[2]))
