<div align="center">

# 🤖 Programmation / Automatisation

**Automatisation d'échanges réseau contraints par le temps**
(le serveur pose des questions/calculs en boucle avec un timeout serré)

![Scripts](https://img.shields.io/badge/scripts-4-informational.svg)

</div>

[⬅ Retour au sommaire principal](../README.md)

---

## 📜 Scripts

| Script | But |
|---|---|
| [`tcp_pwntools_automation_generic.py`](tcp_pwntools_automation_generic.py) | Patron générique pwntools pour automatiser un dialogue TCP question/réponse répété, réutilisable sur plusieurs cibles similaires. |
| [`recurrence_relation_closed_form_solver.py`](recurrence_relation_closed_form_solver.py) | Calculer instantanément le terme U(N) d'une suite récurrente linéaire via sa forme close, plutôt que de boucler N fois côté client (trop lent). |
| [`multi_encoding_100_round_decoder.py`](multi_encoding_100_round_decoder.py) | Détecter et décoder automatiquement, round par round, un message parmi plusieurs encodages possibles (morse, hex, base32/64/85). |
| [`polynomial_equation_solver_rounds.py`](polynomial_equation_solver_rounds.py) | Résoudre automatiquement une équation polynomiale à coefficients variables reçue à chaque round (numpy.roots / résolution analytique). |

## ⚡ Prérequis

> `pwntools` · `numpy` · `sympy` — détail des commandes d'installation dans le [README racine](../README.md).
