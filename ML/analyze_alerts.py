"""Resume os alertas do Wazuh Indexer por nível, regra, agente e técnica."""

from __future__ import annotations

import argparse
import os
import sys
from urllib.parse import urlsplit

import requests

INDICE = "wazuh-alerts-*"


def montar_consulta(horas: int, topo: int) -> dict:
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"range": {"timestamp": {"gte": f"now-{horas}h", "lte": "now"}}},
        "aggs": {
            "por_nivel": {"terms": {"field": "rule.level", "size": 20,
                                    "order": {"_key": "desc"}}},
            "por_regra": {"terms": {"field": "rule.description", "size": topo}},
            "por_agente": {"terms": {"field": "agent.name", "size": topo}},
            "por_mitre": {"terms": {"field": "rule.mitre.id", "size": topo}},
        },
    }


def _bloco(titulo: str, buckets: list[dict], rotulo_chave: str) -> list[str]:
    linhas = [f"\n{titulo}", "-" * len(titulo)]
    if not buckets:
        linhas.append("(sem dados)")
        return linhas
    for b in buckets:
        chave = "".join(c if c.isprintable() else "?" for c in str(b["key"]))
        linhas.append(f"{b['doc_count']:>8}  {rotulo_chave}{chave}")
    return linhas


def formatar_resumo(resposta: dict, horas: int) -> str:
    if resposta["timed_out"] or resposta["_shards"]["failed"]:
        raise ValueError("Busca parcial no indexer.")
    total = resposta["hits"]["total"]["value"]
    if type(total) is not int or total < 0:
        raise ValueError("Contagem de alertas inválida.")
    aggs = resposta["aggregations"]
    linhas = [f"Alertas nas últimas {horas}h: {total}"]
    linhas += _bloco("Por nível da regra", aggs["por_nivel"]["buckets"], "nível ")
    linhas += _bloco("Regras mais frequentes", aggs["por_regra"]["buckets"], "")
    linhas += _bloco("Agentes", aggs["por_agente"]["buckets"], "")
    linhas += _bloco("Técnicas MITRE ATT&CK", aggs["por_mitre"]["buckets"], "")
    return "\n".join(linhas)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default=os.environ.get("WAZUH_INDEXER_URL", "https://localhost:9200"))
    ap.add_argument("--user", default=os.environ.get("INDEXER_USER"))
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()
    try:
        url = urlsplit(args.url)
        porta = url.port
    except ValueError:
        ap.error("URL do indexer inválida.")
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.path not in ("", "/") or url.query or url.fragment or porta == 0):
        ap.error("Informe uma URL HTTPS do indexer sem credenciais, caminho ou parâmetros.")
    if not (1 <= args.hours <= 168 and 1 <= args.top <= 100):
        ap.error("--hours deve estar entre 1 e 168 e --top entre 1 e 100.")
    senha = os.environ.get("INDEXER_PASSWORD")
    if not args.user or not senha:
        print("Defina INDEXER_USER e INDEXER_PASSWORD para uma conta de leitura.", file=sys.stderr)
        return 2

    try:
        resp = requests.post(
            f"{args.url.rstrip('/')}/{INDICE}/_search",
            json=montar_consulta(args.hours, args.top),
            params={"allow_partial_search_results": "false"},
            auth=(args.user, senha),
            verify=os.environ.get("WAZUH_CA_CERT") or True,
            timeout=30,
            allow_redirects=False,
        )
    except requests.exceptions.SSLError:
        print("Falha de TLS. Confira WAZUH_CA_CERT e o nome no certificado.",
              file=sys.stderr)
        return 1
    except requests.exceptions.RequestException as erro:
        print(f"Não consegui falar com o indexer: {type(erro).__name__}", file=sys.stderr)
        return 1
    except OSError:
        print("Não consegui acessar o arquivo da CA.", file=sys.stderr)
        return 1

    if resp.status_code == 401:
        print("Credenciais recusadas (HTTP 401).", file=sys.stderr)
        return 1
    if resp.status_code != 200:
        print(f"Erro do indexer: HTTP {resp.status_code}.", file=sys.stderr)
        return 1

    try:
        resumo = formatar_resumo(resp.json(), args.hours)
    except (ValueError, KeyError, TypeError):
        print("O indexer retornou uma busca incompleta ou uma resposta inválida.", file=sys.stderr)
        return 1
    print(resumo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
