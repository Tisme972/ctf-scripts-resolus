#!/usr/bin/env python3
"""
gsm_sms_7bit_tpdu_decode.py

Contexte : capture GSM (trames Linux cooked SLL)
contenant un PDU SMS-DELIVER. Décodage manuel complet d'un PDU SMS
(SMSC, expéditeur, timestamp, et payload en encodage GSM 7-bit "packé").

Usage:
    python3 gsm_sms_7bit_tpdu_decode.py <pdu_hex>

Exemple :
    python3 gsm_sms_7bit_tpdu_decode.py \\
      0791233010210068040b917120336603f800002140206165028047c7f79b0c52bfc52c101d5d0699d9e133283d0785e764f87b6da7956bb7f82d2c8b
"""
import sys

GSM_7BIT_ALPHABET = (
    "@£$¥èéùìòÇ\nØø\rÅå"
    "Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ"
    " !\"#¤%&'()*+,-./"
    "0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNO"
    "PQRSTUVWXYZÄÖÑÜ§"
    "¿abcdefghijklmno"
    "pqrstuvwxyzäöñüà"
)


def decode_bcd_swapped(data: bytes) -> str:
    """Décode des chiffres BCD avec nibbles inversés (format numéro GSM)."""
    out = ""
    for b in data:
        lo, hi = b & 0xF, (b >> 4) & 0xF
        if lo != 0xF:
            out += str(lo)
        if hi != 0xF:
            out += str(hi)
    return out


def gsm7_unpack_septets(data: bytes, septet_count: int) -> list[int]:
    """Dépaquette des octets 8-bit en septets 7-bit (encodage GSM par défaut)."""
    bits, bit_count, septets = 0, 0, []
    for byte in data:
        bits |= byte << bit_count
        bit_count += 8
        while bit_count >= 7 and len(septets) < septet_count:
            septets.append(bits & 0x7F)
            bits >>= 7
            bit_count -= 7
    return septets


def gsm7_to_text(septets: list[int]) -> str:
    text = ""
    i = 0
    while i < len(septets):
        s = septets[i]
        if s == 0x1B and i + 1 < len(septets):
            text += "?"  # caractère d'extension, non géré ici
            i += 2
        else:
            text += GSM_7BIT_ALPHABET[s] if s < len(GSM_7BIT_ALPHABET) else "?"
            i += 1
    return text


def decode_sms_pdu(pdu_hex: str):
    pdu = bytes.fromhex(pdu_hex)
    off = 0

    smsc_len = pdu[off]; off += 1
    smsc_digits = pdu[off + 1:off + smsc_len]  # +1 pour sauter le byte type
    smsc = "+" + decode_bcd_swapped(smsc_digits)
    off += smsc_len

    first_octet = pdu[off]; off += 1  # TP-MTI (SMS-DELIVER = 0x04 généralement)

    addr_len_digits = pdu[off]; off += 1
    off += 1  # type d'adresse
    addr_bytes_len = (addr_len_digits + 1) // 2
    sender = "+" + decode_bcd_swapped(pdu[off:off + addr_bytes_len])[:addr_len_digits]
    off += addr_bytes_len

    pid = pdu[off]; off += 1
    dcs = pdu[off]; off += 1  # 0x00 = GSM 7-bit par défaut

    scts_raw = pdu[off:off + 7]; off += 7
    ts = decode_bcd_swapped(scts_raw)
    timestamp = f"{ts[0:2]}/{ts[2:4]}/{ts[4:6]} {ts[6:8]}:{ts[8:10]}:{ts[10:12]}"

    udl = pdu[off]; off += 1  # nombre de septets utiles
    user_data = pdu[off:]

    septets = gsm7_unpack_septets(user_data, udl)
    message = gsm7_to_text(septets)

    return {
        "smsc": smsc,
        "sender": sender,
        "pid": pid,
        "dcs": dcs,
        "timestamp": timestamp,
        "message": message,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <pdu_hex>", file=sys.stderr)
        sys.exit(1)

    result = decode_sms_pdu(sys.argv[1])
    print(f"SMSC       : {result['smsc']}")
    print(f"Expéditeur : {result['sender']}")
    print(f"Timestamp  : {result['timestamp']}")
    print(f"PID/DCS    : 0x{result['pid']:02x} / 0x{result['dcs']:02x}")
    print(f"Message    : {result['message']}")
