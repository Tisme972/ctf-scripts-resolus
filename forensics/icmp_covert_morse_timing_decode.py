#!/usr/bin/env python3
"""
icmp_covert_morse_timing_decode.py

Contexte : pcap contenant un canal caché ICMP. Toutes les
requêtes echo (type 8) ont la même taille de payload : la donnée n'est PAS
dans le contenu des paquets mais dans leur TIMING (canal de timing covert).

Principe découvert :
  - La parité de la seconde du timestamp (second % 60) code un point ou un
    trait Morse : pair = point '.', impair = trait '-'
  - Un écart (gap) entre deux paquets >= 1.3s signale une fin de lettre.

Pré-requis : extraire d'abord les timestamps des requêtes echo avec tshark :
    tshark -r capture.pcapng -Y "icmp.type == 8 && ip.src==<STA> && ip.dst==<AP>" \
        -T fields -e frame.number -e frame.time_epoch -e icmp.seq

Usage:
    python3 icmp_covert_morse_timing_decode.py timestamps.txt
    (un timestamp epoch flottant par ligne, triés par ordre chronologique)
"""
import sys

MORSE_TABLE = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F',
    '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L',
    '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R',
    '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
    '-.--': 'Y', '--..': 'Z',
    '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4',
    '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
}

LETTER_GAP_THRESHOLD = 1.3  # secondes, seuil empirique déterminé sur le challenge


def decode_morse_from_timestamps(timestamps: list[float]) -> str:
    symbols = []
    for ts in timestamps:
        second = int(ts) % 60
        symbols.append('.' if second % 2 == 0 else '-')

    # Regroupement en lettres selon les écarts inter-paquets
    letters = []
    current_letter = symbols[0]
    for i in range(1, len(timestamps)):
        gap = timestamps[i] - timestamps[i - 1]
        if gap >= LETTER_GAP_THRESHOLD:
            letters.append(current_letter)
            current_letter = symbols[i]
        else:
            current_letter += symbols[i]
    letters.append(current_letter)

    decoded = ''.join(MORSE_TABLE.get(code, '?') for code in letters)
    return decoded


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <timestamps.txt>", file=sys.stderr)
        sys.exit(1)

    with open(sys.argv[1]) as f:
        ts_list = [float(line.strip()) for line in f if line.strip()]

    result = decode_morse_from_timestamps(ts_list)
    print(f"[+] Message décodé : {result}")
