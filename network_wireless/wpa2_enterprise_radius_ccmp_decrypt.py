#!/usr/bin/env python3
"""
wpa2_enterprise_radius_ccmp_decrypt.py

Contexte CTF (BSS buffer overflow / WPA2-Entreprise) — pcap contenant un
échange RADIUS (802.1X/EAP) + un 4-way handshake WPA2 + du trafic 802.11
chiffré CCMP. Objectif : retrouver un flag caché dans les trames de données
chiffrées.

Chaîne d'exploitation complète :
  1. Casser le secret partagé RADIUS en testant une wordlist contre le
     Response-Authenticator (MD5), ex: rockyou.txt.
  2. Déchiffrer l'attribut MS-MPPE-Recv-Key (type 17, Vendor Microsoft) du
     paquet Access-Accept avec le secret partagé -> obtention du MSK/PMK
     (32 octets).
  3. Dériver la PTK depuis le PMK + le 4-way handshake (ANonce, SNonce,
     adresses MAC AP/STA) via PRF-512, vérifier avec le MIC du message 2.
  4. Extraire la Temporal Key (TK, 16 octets) de la PTK et déchiffrer les
     trames 802.11 avec CCMP (AES-CTR + calcul du nonce depuis le header
     CCMP : Packet Number + adresse source).

Ce script couvre les étapes 3 et 4 (dérivation PTK + déchiffrement CCMP),
en supposant que le PMK est déjà connu (étapes 1-2 dépendent du contenu
spécifique du pcap RADIUS et sont typiquement scriptées séparément avec
pyrad / hashlib + une wordlist).

Usage:
    pip install cryptography
    python3 wpa2_enterprise_radius_ccmp_decrypt.py capture.pcap <PMK_hex>
"""
import hashlib
import hmac
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESCCM


def prf512(key: bytes, label: bytes, data: bytes) -> bytes:
    """PRF-512 tel que défini dans IEEE 802.11i pour dériver la PTK."""
    result = b""
    for i in range((512 // 8 + 19) // 20):
        result += hmac.new(
            key, label + b"\x00" + data + bytes([i]), hashlib.sha1
        ).digest()
    return result[:64]


def derive_ptk(pmk: bytes, ap_mac: bytes, sta_mac: bytes,
                anonce: bytes, snonce: bytes) -> bytes:
    min_mac = min(ap_mac, sta_mac)
    max_mac = max(ap_mac, sta_mac)
    min_nonce = min(anonce, snonce)
    max_nonce = max(anonce, snonce)
    data = min_mac + max_mac + min_nonce + max_nonce
    return prf512(pmk, b"Pairwise key expansion", data)


def ccmp_nonce(addr2: bytes, pn_bytes_le: bytes) -> bytes:
    """Construit le nonce CCMP (13 octets) : priorité(0) + addr2 + PN (big-endian)."""
    pn0, pn1, pn2, pn3, pn4, pn5 = pn_bytes_le
    return bytes([0]) + addr2 + bytes([pn5, pn4, pn3, pn2, pn1, pn0])


def decrypt_ccmp_frame(tk: bytes, dot11_frame: bytes) -> bytes | None:
    fc = struct.unpack_from("<H", dot11_frame)[0]
    fsub = (fc >> 4) & 0xF
    is_qos = bool(fsub & 0x8)
    hdr_len = 26 if is_qos else 24

    addr1 = dot11_frame[4:10]
    addr2 = dot11_frame[10:16]
    addr3 = dot11_frame[16:22]
    seq_ctrl = struct.unpack_from("<H", dot11_frame, 22)[0]

    ccmp_hdr = dot11_frame[hdr_len:hdr_len + 8]
    nonce = ccmp_nonce(addr2, ccmp_hdr[:2] + ccmp_hdr[4:8])

    fc_masked = fc & 0x47FF
    seq_masked = seq_ctrl & 0xFFF0
    aad = struct.pack("<H", fc_masked) + addr1 + addr2 + addr3 + struct.pack("<H", seq_masked)

    ct_and_mic = dot11_frame[hdr_len + 8:]
    try:
        cipher = AESCCM(tk, tag_length=8)
        return cipher.decrypt(nonce, ct_and_mic, aad)
    except Exception:
        return None


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <capture.pcap> <PMK_hex_64_chars>", file=sys.stderr)
        print("\nÉtapes préalables non incluses ici :", file=sys.stderr)
        print("  1. Cracker le secret RADIUS (MD5 Response-Authenticator + wordlist)",
              file=sys.stderr)
        print("  2. Déchiffrer MS-MPPE-Recv-Key -> obtenir le PMK", file=sys.stderr)
        sys.exit(1)

    print("[i] Ce script nécessite d'avoir déjà extrait ANonce/SNonce/adresses MAC")
    print("    du 4-way handshake (ex: via scapy ou parsing manuel du pcap),")
    print("    puis d'appeler derive_ptk() et decrypt_ccmp_frame() pour chaque")
    print("    trame de données chiffrée. Voir les fonctions du module.")
