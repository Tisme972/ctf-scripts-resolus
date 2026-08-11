#!/usr/bin/env python3
"""
kibana_elasticsearch_console_proxy_query.py

Contexte (exercice de threat hunting) — cibles Kibana
7.17.8 / Elasticsearch contenant des logs Windows Sysmon liés à un scénario
d'infection par malware. Objectif : répondre à des questions d'investigation
en interrogeant les logs (nom de fichier déposé, arguments d'un
processus, outil PowerShell utilisé, etc.).

Point clé retenu : l'appel direct à l'API Elasticsearch (port 9200) peut
échouer si les indices sont en état RED (shards non assignés). Passer par
le proxy console de Kibana contourne cette limitation :

    GET/POST http://<target>:5601/api/console/proxy?path=<index>/_search&method=POST
    Header requis : kbn-xsrf: true

Le champ correct pour filtrer par type d'événement Sysmon est `event.code`
(pas `winlog.event_id` sur ces instances). Une recherche plein texte sur
`message` avec wildcard est souvent plus fiable qu'un filtre exact de champ
pour localiser un artefact par son nom.

Usage:
    python3 kibana_elasticsearch_console_proxy_query.py <target_ip> "<mot_cle>"
"""
import sys

import requests


def kibana_console_proxy_search(target_ip: str, index_pattern: str,
                                  query_body: dict, kibana_port: int = 5601):
    url = f"http://{target_ip}:{kibana_port}/api/console/proxy"
    params = {"path": f"{index_pattern}/_search", "method": "POST"}
    headers = {"kbn-xsrf": "true", "Content-Type": "application/json"}

    resp = requests.post(url, params=params, headers=headers, json=query_body, timeout=20)
    return resp.json()


def search_message_wildcard(target_ip: str, keyword: str, index_pattern: str = "*"):
    query = {
        "query": {
            "wildcard": {
                "message": f"*{keyword}*"
            }
        },
        "size": 20,
    }
    return kibana_console_proxy_search(target_ip, index_pattern, query)


def filter_by_sysmon_event_code(target_ip: str, event_code: int, index_pattern: str = "*"):
    query = {
        "query": {
            "term": {"event.code": event_code}
        },
        "size": 50,
    }
    return kibana_console_proxy_search(target_ip, index_pattern, query)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <target_ip> <mot_cle_a_chercher>", file=sys.stderr)
        sys.exit(1)

    target, keyword = sys.argv[1], sys.argv[2]

    print(f"[*] Vérification du statut Kibana sur {target}...")
    status = requests.get(f"http://{target}:5601/api/status", headers={"kbn-xsrf": "true"},
                           timeout=15).json()
    print(f"    Kibana version : {status.get('version', {}).get('number')}")

    print(f"[*] Recherche du mot-clé '{keyword}' dans les logs...")
    results = search_message_wildcard(target, keyword)

    hits = results.get("hits", {}).get("hits", [])
    print(f"[+] {len(hits)} résultat(s) trouvé(s) :")
    for hit in hits[:10]:
        source = hit.get("_source", {})
        print(f"  - index={hit.get('_index')} message={source.get('message', '')[:150]}")
