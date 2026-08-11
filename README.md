<div align="center">

# 🛡️ CTF Scripts — Resolus

**Collection de scripts de sécurité offensive & défensive**
Écrits pour résoudre des challenges techniques (CTF, exercices d'entraînement),
puis nettoyés et documentés pour être directement réutilisables.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.x-3776AB.svg?logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/shell-bash-4EAA25.svg?logo=gnu-bash&logoColor=white)
![Scripts](https://img.shields.io/badge/scripts-25-informational.svg)
![Status](https://img.shields.io/badge/usage-educational%20only-critical.svg)

</div>

---

> [!WARNING]
> Ces scripts sont publiés à des **fins pédagogiques et de démonstration
> technique**. Ils ciblent des environnements d'entraînement (CTF, labs) et
> ne doivent en **aucun cas** être utilisés contre des systèmes sans
> autorisation explicite et préalable.

Chaque script porte en en-tête son **contexte**, la **technique ou
vulnérabilité exploitée**, et son **usage**. Un `README.md` dans chaque
dossier détaille le but de chaque script de la catégorie.

## 📚 Sommaire

<div align="center">

| | Catégorie | Scripts | Description |
|:---:|---|:---:|---|
| 🧬 | [`forensics/`](forensics/) | `11` | Analyse mémoire, disque, réseau et Active Directory |
| 📡 | [`network_wireless/`](network_wireless/) | `5` | WiFi (WPA2-Enterprise), TLS, GSM, captures pcap |
| 🌐 | [`web_exploitation/`](web_exploitation/) | `2` | Injection SQL, connexion à des bases de données |
| ⚙️ | [`reverse_binary_exploitation/`](reverse_binary_exploitation/) | `2` | Rétro-ingénierie, crackme, shellcode ARM |
| 🤖 | [`programmation_automation/`](programmation_automation/) | `4` | Automatisation d'échanges TCP, décodeurs |
| 🔎 | [`soc_threat_hunting/`](soc_threat_hunting/) | `1` | Requêtage et investigation Kibana / Elasticsearch |

</div>

Chaque lien mène vers le README détaillé de la catégorie : liste des
scripts, description précise et prérequis spécifiques.

## 🗂️ Structure du dépôt

```
ctf_scripts_resolus/
├── forensics/                     # Mémoire, disque, réseau, Active Directory
├── network_wireless/              # WiFi, TLS, GSM, pcap
├── web_exploitation/              # Injection SQL, DB
├── reverse_binary_exploitation/   # Crackme, shellcode
├── programmation_automation/      # Automatisation TCP, décodeurs
├── soc_threat_hunting/            # Kibana / Elasticsearch
├── LICENSE
└── README.md
```

## ⚡ Prérequis généraux

La plupart des scripts sont en **Python 3** ou en **Bash** et s'appuient
sur les paquets ci-dessous. Les prérequis propres à une catégorie sont
rappelés dans son README.

<details>
<summary><strong>Bibliothèques Python</strong></summary>

```bash
pip install pwntools pycryptodome cryptography pykeepass requests numpy scipy \
    openai-whisper --break-system-packages
```

</details>

<details>
<summary><strong>Outils système (Debian/Ubuntu)</strong></summary>

```bash
apt-get install -y tshark foremost exiftool qemu-utils qemu-user-static \
    libc6-i386 mdadm mtools
```

</details>

<details>
<summary><strong>Impacket</strong> (secretsdump.py, etc.)</summary>

```bash
pip install impacket --break-system-packages
```

</details>

## 🚀 Utilisation

Chaque script est **autonome** et documenté en en-tête (contexte, usage,
arguments attendus). Se référer à l'en-tête du script ou au README de son
dossier avant exécution.

## 📄 Licence

Ce dépôt est publié sous licence **MIT** (voir [`LICENSE`](LICENSE)). Les
outils tiers mentionnés (pwntools, impacket, foremost, etc.) conservent
leurs licences respectives.

<div align="center">

---

*Fait avec 🧠 pour l'apprentissage de la sécurité offensive et défensive.*

</div>
