#!/bin/bash
# tls_rsa_pcap_decrypt.sh
#
# Contexte : pcap contenant un échange
# HTTP sur TLS avec la cipher suite TLS_RSA_WITH_AES_256_CBC_SHA (0x0035),
# c'est-à-dire un échange de clé RSA classique (PAS de Forward Secrecy).
# Un indice ("inurl:server.pem") pointait vers une clé privée de
# démo PUBLIQUEMENT connue (le certificat de démo M2Crypto).
#
# Méthode :
#   1. Identifier la cipher suite dans le Client/Server Hello (tshark).
#   2. Chercher/récupérer la clé privée correspondante si elle est publique
#      (ici : demo M2Crypto server-expired.pem sur GitHub).
#   3. Vérifier que le modulus RSA de la clé correspond au certificat vu
#      dans le pcap (sinon la clé n'est pas la bonne).
#   4. Fournir la clé privée à tshark via l'option tls.keys_list pour
#      déchiffrer et suivre le flux TCP en clair.
#
# Usage:
#   ./tls_rsa_pcap_decrypt.sh capture.pcap server_ip server_port chemin_cle.pem

set -euo pipefail

PCAP="${1:?Usage: $0 <capture.pcap> <server_ip> <server_port> <cle_privee.pem>}"
SERVER_IP="${2:?}"
SERVER_PORT="${3:?}"
KEY_FILE="${4:?}"

echo "[*] Cipher suite négociée (Client/Server Hello) :"
tshark -r "${PCAP}" -Y "tls.handshake.type == 2" \
    -T fields -e tls.handshake.ciphersuite 2>/dev/null

echo ""
echo "[*] Vérification du modulus RSA du certificat vs la clé fournie :"
tshark -r "${PCAP}" -Y "tls.handshake.certificate" \
    --export-objects tls,/tmp/tls_certs 2>/dev/null || true
if ls /tmp/tls_certs/*.cer >/dev/null 2>&1; then
    openssl x509 -inform der -in /tmp/tls_certs/*.cer -noout -modulus | md5sum
    openssl rsa -in "${KEY_FILE}" -noout -modulus | md5sum
    echo "  (les deux MD5 ci-dessus doivent correspondre pour confirmer la clé)"
fi

echo ""
echo "[*] Déchiffrement de la session et extraction du flux applicatif..."
tshark -r "${PCAP}" \
    -o "tls.keys_list:${SERVER_IP},${SERVER_PORT},http,${KEY_FILE}" \
    -q -z follow,tls,ascii,0

echo ""
echo "[+] Le flag/flux en clair devrait apparaître ci-dessus dans le follow stream."
