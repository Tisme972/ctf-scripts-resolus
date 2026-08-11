<div align="center">

# 🧬 Forensics

**Analyse mémoire, disque, réseau et Active Directory**

![Scripts](https://img.shields.io/badge/scripts-11-informational.svg)

</div>

[⬅ Retour au sommaire principal](../README.md)

---

## 📜 Scripts

| Script | But |
|---|---|
| [`usb_image_carving_foremost_exif.sh`](usb_image_carving_foremost_exif.sh) | Monter une image disque FAT16, récupérer un fichier supprimé par file carving (foremost) et en lire les métadonnées EXIF/XMP. |
| [`keepass_cve_2023_32784_recover.py`](keepass_cve_2023_32784_recover.py) | Récupérer un master password KeePass fragmenté dans un dump mémoire (CVE-2023-32784), en brute-forçant localement les 1-2 premiers caractères ambigus. |
| [`windows_memdump_hostname_utf16.py`](windows_memdump_hostname_utf16.py) | Extraire le nom d'une machine Windows depuis un dump mémoire brut, en repérant la clé de registre ComputerName encodée en UTF-16LE. |
| [`ova_vmdk_mount_extract.sh`](ova_vmdk_mount_extract.sh) | Monter une VM au format OVA/VMDK (tar → qemu-img → qemu-nbd) pour en extraire des fichiers sans hyperviseur complet. |
| [`icmp_covert_morse_timing_decode.py`](icmp_covert_morse_timing_decode.py) | Décoder un canal caché ICMP où l'information est encodée dans le timing des paquets (Morse par timing), pas dans leur contenu. |
| [`ldap_json_kerberoastable_finder.py`](ldap_json_kerberoastable_finder.py) | Identifier un compte "Kerberoastable" dans un export JSON LDAP/AD en filtrant sur SPN + userAccountControl. |
| [`secretsdump_ad_offline.sh`](secretsdump_ad_offline.sh) | Extraire les secrets d'un contrôleur de domaine AD (hash NTLM, clés Kerberos) 100% hors-ligne depuis ntds.dit + ruches SYSTEM/SAM/SECURITY. |
| [`blind_sqli_timing_password_extract.py`](blind_sqli_timing_password_extract.py) | Reconstruire un mot de passe exfiltré via injection SQL aveugle temporelle, en analysant les deltas de timing dans des logs Apache. |
| [`dns_exfiltration_png_rebuild.py`](dns_exfiltration_png_rebuild.py) | Reconstruire un fichier binaire (image PNG) exfiltré fragment par fragment via des requêtes DNS. |
| [`gpp_groups_xml_cpassword_decrypt.py`](gpp_groups_xml_cpassword_decrypt.py) | Déchiffrer un mot de passe "cpassword" GPP/Groups.xml avec la clé AES statique publiée par Microsoft (MS14-025 / CVE-2014-1812). |
| [`rubberducky_inject_bin_decode.py`](rubberducky_inject_bin_decode.py) | Décoder un payload USB Rubber Ducky compilé (inject.bin) pour reconstituer les frappes clavier injectées. |

## ⚡ Prérequis

> `tshark` · `foremost` · `exiftool` · `qemu-utils` · `mtools` · `impacket` (secretsdump.py) · `pykeepass`
> — détail des commandes d'installation dans le [README racine](../README.md).
