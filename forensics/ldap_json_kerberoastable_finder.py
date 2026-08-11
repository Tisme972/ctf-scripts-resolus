#!/usr/bin/env python3
"""
ldap_json_kerberoastable_finder.py

Contexte : export JSON d'un annuaire LDAP/AD. Objectif :
identifier le compte "Kerberoastable" (celui qu'un attaquant ciblerait
pour demander un ticket TGS chiffré avec son hash NTLM, crackable hors-ligne).

Un compte est Kerberoastable si et seulement si :
  1. C'est un compte UTILISATEUR (objectClass=user, PAS computer, PAS krbtgt)
  2. Il possède au moins un servicePrincipalName (SPN)
  3. Le compte est ACTIVÉ (userAccountControl ne contient pas le flag
     ACCOUNTDISABLE = 0x2, et n'est pas le compte krbtgt lui-même désactivé)

Usage:
    python3 ldap_json_kerberoastable_finder.py ldap_dump.json
"""
import json
import sys

ACCOUNTDISABLE = 0x2


def is_kerberoastable(entry: dict) -> bool:
    obj_classes = entry.get("objectClass", [])
    if isinstance(obj_classes, str):
        obj_classes = [obj_classes]

    if "computer" in obj_classes:
        return False  # compte machine, pas un vrai compte de service utilisateur

    sam_account = entry.get("sAMAccountName", "")
    if sam_account.rstrip("$").lower() == "krbtgt":
        return False  # compte système intégré

    spns = entry.get("servicePrincipalName", [])
    if isinstance(spns, str):
        spns = [spns]
    if not spns:
        return False  # pas de SPN => rien à roaster

    uac = entry.get("userAccountControl")
    if uac is not None and int(uac) & ACCOUNTDISABLE:
        return False  # compte désactivé

    return True


def scan_ldap_dump(path: str):
    with open(path) as f:
        data = json.load(f)

    # Le JSON peut être une liste d'entrées ou un dict {"entries": [...]}
    entries = data if isinstance(data, list) else data.get("entries", data.get("results", []))

    results = []
    for entry in entries:
        if is_kerberoastable(entry):
            results.append({
                "sAMAccountName": entry.get("sAMAccountName"),
                "displayName": entry.get("displayName") or entry.get("cn"),
                "mail": entry.get("mail"),
                "servicePrincipalName": entry.get("servicePrincipalName"),
            })
    return results


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <ldap_dump.json>", file=sys.stderr)
        sys.exit(1)

    targets = scan_ldap_dump(sys.argv[1])
    if not targets:
        print("[-] Aucun compte Kerberoastable trouvé.")
    for t in targets:
        print("[+] Compte Kerberoastable trouvé :")
        for k, v in t.items():
            print(f"      {k}: {v}")
