#!/usr/bin/env python3
"""
multi_encoding_100_round_decoder.py

Contexte (challenge programmation, port 52017) — le serveur
envoie 100 messages successifs, chacun encodé avec un schéma différent
parmi : morse, hexadécimal, base32, base64, base85. Il faut détecter
automatiquement le type d'encodage à chaque round et répondre avec le
texte décodé, le tout de façon suffisamment rapide pour tenir dans le
timeout du serveur.

Usage:
    pip install pwntools
    python3 multi_encoding_100_round_decoder.py <host> <port>
"""
import base64
import re
import sys

from pwn import remote

MORSE_TABLE = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F',
    '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L',
    '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R',
    '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
    '-.--': 'Y', '--..': 'Z',
    '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4',
    '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
}


def decode_morse(text: str) -> str:
    words = text.strip().split(" / ") if " / " in text else [text.strip()]
    decoded_words = []
    for word in words:
        letters = word.split()
        decoded_words.append(''.join(MORSE_TABLE.get(l, '') for l in letters))
    return ' '.join(decoded_words)


def try_decode(message: str) -> str:
    message = message.strip()

    # 1. Morse : ne contient que des points, tirets, espaces et '/'
    if re.fullmatch(r"[.\-/ ]+", message):
        return decode_morse(message)

    # 2. Hexadécimal : uniquement 0-9a-f, longueur paire
    if re.fullmatch(r"[0-9a-fA-F]+", message) and len(message) % 2 == 0:
        try:
            return bytes.fromhex(message).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            pass

    # 3. Base32 : alphabet A-Z2-7, souvent avec padding '='
    if re.fullmatch(r"[A-Z2-7=]+", message):
        try:
            return base64.b32decode(message).decode("utf-8")
        except Exception:
            pass

    # 4. Base85 : essayer avant base64 (alphabet plus restrictif à tester)
    try:
        return base64.b85decode(message).decode("utf-8")
    except Exception:
        pass

    # 5. Base64 : dernier recours (alphabet le plus permissif)
    try:
        padded = message + "=" * (-len(message) % 4)
        return base64.b64decode(padded).decode("utf-8")
    except Exception:
        pass

    return message  # déjà en clair, ou format non reconnu


def run(host: str, port: int, max_rounds: int = 120):
    conn = remote(host, port)
    for round_num in range(max_rounds):
        try:
            line = conn.recvline(timeout=5).decode(errors="replace").strip()
        except EOFError:
            break
        if not line:
            continue

        print(f"[round {round_num}] reçu: {line[:80]}")
        if "flag" in line.lower() or "{" in line:
            print(f"[+] Flag potentiel : {line}")
            break

        decoded = try_decode(line)
        print(f"           décodé : {decoded[:80]}")
        conn.sendline(decoded.encode())

    conn.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <host> <port>", file=sys.stderr)
        sys.exit(1)
    run(sys.argv[1], int(sys.argv[2]))
