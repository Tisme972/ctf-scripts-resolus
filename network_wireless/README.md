<div align="center">

# 📡 Réseau / Sans-fil

**Analyse et déchiffrement de trafic réseau : WiFi, TLS, GSM, captures multi-protocoles**

![Scripts](https://img.shields.io/badge/scripts-5-informational.svg)

</div>

[⬅ Retour au sommaire principal](../README.md)

---

## 📜 Scripts

| Script | But |
|---|---|
| [`wpa2_enterprise_radius_ccmp_decrypt.py`](wpa2_enterprise_radius_ccmp_decrypt.py) | Casser un secret partagé RADIUS (802.1X/EAP), dériver le MSK/PMK et déchiffrer du trafic 802.11 chiffré CCMP. |
| [`tls_rsa_pcap_decrypt.sh`](tls_rsa_pcap_decrypt.sh) | Déchiffrer une capture TLS échangée avec RSA (sans Forward Secrecy) à partir de la clé privée du serveur. |
| [`gsm_sms_7bit_tpdu_decode.py`](gsm_sms_7bit_tpdu_decode.py) | Décoder manuellement un PDU SMS-DELIVER GSM (SMSC, expéditeur, timestamp, payload 7-bit "packé"). |
| [`am_radio_whisper_decode.py`](am_radio_whisper_decode.py) | Démoduler/filtrer un signal radio AM (NumPy/SciPy) puis transcrire la voix qu'il contient (Whisper). |
| [`pcap_smb_ftp_nfs_carving.sh`](pcap_smb_ftp_nfs_carving.sh) | Extraire tous les fichiers transférés dans une capture multi-protocoles SMB/FTP/NFS, y compris le trafic NFS (pas d'export natif tshark). |

## ⚡ Prérequis

> `tshark` — détail des commandes d'installation dans le [README racine](../README.md).
