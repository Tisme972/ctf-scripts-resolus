#!/usr/bin/env python3
"""
rubberducky_inject_bin_decode.py

Contexte : fichier binaire trouvé sur le bureau d'un suspect,
identifié comme un payload compilé USB Rubber Ducky (inject.bin, BadUSB).
Chaque instruction fait 2 octets : [modifier][keycode HID].

Retour d'expérience important : l'analyse statique seule du
payload (reconstruction manuelle des touches) ne suffisait PAS à obtenir le
flag — le script exécutait en réalité un téléchargement + exécution d'un .exe
dont le NOM (une fois l'URL/commande décodée) était lui-même un hex-encodage
("666c61676765643f" -> "flagged?"), et le FLAG réel était la sortie affichée
par l'exécutable une fois lancé. Ne pas s'arrêter au décodage du script Ducky :
il faut suivre la chaîne jusqu'au bout (payload -> commande -> fichier
téléchargé -> exécution).

Référence officielle du format : https://github.com/hak5/usbrubberducky-payloads
Décodeur en ligne pratique pour vérification croisée : ducktoolkit.com

Usage:
    python3 rubberducky_inject_bin_decode.py file.bin
"""
import sys

US_HID = {
    0x04: 'a', 0x05: 'b', 0x06: 'c', 0x07: 'd', 0x08: 'e', 0x09: 'f',
    0x0a: 'g', 0x0b: 'h', 0x0c: 'i', 0x0d: 'j', 0x0e: 'k', 0x0f: 'l',
    0x10: 'm', 0x11: 'n', 0x12: 'o', 0x13: 'p', 0x14: 'q', 0x15: 'r',
    0x16: 's', 0x17: 't', 0x18: 'u', 0x19: 'v', 0x1a: 'w', 0x1b: 'x',
    0x1c: 'y', 0x1d: 'z',
    0x1e: '1', 0x1f: '2', 0x20: '3', 0x21: '4', 0x22: '5', 0x23: '6',
    0x24: '7', 0x25: '8', 0x26: '9', 0x27: '0',
    0x28: '\n', 0x29: '[ESC]', 0x2a: '[BKSP]', 0x2b: '\t', 0x2c: ' ',
    0x2d: '-', 0x2e: '=', 0x2f: '[', 0x30: ']', 0x31: '\\',
    0x33: ';', 0x34: "'", 0x35: '`', 0x36: ',', 0x37: '.', 0x38: '/',
}

US_HID_SHIFT = {
    0x04: 'A', 0x05: 'B', 0x06: 'C', 0x07: 'D', 0x08: 'E', 0x09: 'F',
    0x0a: 'G', 0x0b: 'H', 0x0c: 'I', 0x0d: 'J', 0x0e: 'K', 0x0f: 'L',
    0x10: 'M', 0x11: 'N', 0x12: 'O', 0x13: 'P', 0x14: 'Q', 0x15: 'R',
    0x16: 'S', 0x17: 'T', 0x18: 'U', 0x19: 'V', 0x1a: 'W', 0x1b: 'X',
    0x1c: 'Y', 0x1d: 'Z',
    0x1e: '!', 0x1f: '@', 0x20: '#', 0x21: '$', 0x22: '%', 0x23: '^',
    0x24: '&', 0x25: '*', 0x26: '(', 0x27: ')',
    0x2d: '_', 0x2e: '+', 0x2f: '{', 0x30: '}', 0x33: ':', 0x34: '"',
    0x35: '~', 0x36: '<', 0x37: '>', 0x38: '?',
}

MODIFIER_SHIFT = 0x02  # bit correspondant à Left/Right Shift dans le byte modifier


def decode_inject_bin(path: str) -> str:
    with open(path, "rb") as f:
        data = f.read()

    output = []
    for i in range(0, len(data) - 1, 2):
        modifier, keycode = data[i], data[i + 1]
        if keycode == 0:
            continue
        table = US_HID_SHIFT if (modifier & MODIFIER_SHIFT) else US_HID
        output.append(table.get(keycode, f"[0x{keycode:02x}]"))

    return ''.join(output)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <inject.bin>", file=sys.stderr)
        sys.exit(1)

    decoded = decode_inject_bin(sys.argv[1])
    print("[+] Script Ducky décodé (approximatif — vérifier avec ducktoolkit.com) :")
    print(decoded)
    print()
    print("[i] Rappel : suivre la chaîne jusqu'au bout. Si le script télécharge")
    print("    et exécute un fichier, le flag est souvent dans la SORTIE de ce")
    print("    fichier une fois lancé, pas dans le script Ducky lui-même.")
