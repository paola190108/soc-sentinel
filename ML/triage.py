# Reproduz eventos de autenticação e gera casos explicáveis de triagem.

import argparse
import hashlib
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


def normalizar_wazuh(alerta):
    grupos = alerta.get("rule", {}).get("groups", [])
    if "authentication_failed" in grupos:
        resultado = "failure"
    elif "authentication_success" in grupos:
        resultado = "success"
    else:
        return None
    dados = alerta.get("data", {})
    usuario = dados.get("dstuser") or dados.get("srcuser") or dados.get("user")
    if not usuario:
        return None
    return {
        "id": alerta["id"], "timestamp": alerta["timestamp"],
        "host": alerta["agent"]["name"], "user": usuario, "outcome": resultado,
    }


def carregar_eventos(caminho, formato="normalizado"):
    eventos = {}
    with caminho.open(encoding="utf-8") as arquivo:
        for numero, linha in enumerate(arquivo, 1):
            if not linha.strip():
                continue
            try:
                bruto = json.loads(linha)
                if not isinstance(bruto, dict):
                    raise ValueError("Esperado um objeto JSON")
                if formato == "wazuh":
                    bruto = normalizar_wazuh(bruto)
                    if bruto is None:
                        continue
                evento = {campo: bruto[campo] for campo in
                          ("id", "timestamp", "host", "user", "outcome")}
                if any(not isinstance(valor, str) or not valor.strip()
                       for valor in evento.values()):
                    raise ValueError("Campos vazios ou inválidos")
                if evento["outcome"] not in {"failure", "success"}:
                    raise ValueError("Resultado de autenticação desconhecido")
                instante = datetime.fromisoformat(evento["timestamp"])
                if instante.tzinfo is None:
                    raise ValueError("Timestamp sem fuso horário")
                instante = instante.astimezone(timezone.utc)
                evento["timestamp"] = instante.isoformat()
                registro = (instante, evento)
                anterior = eventos.setdefault(evento["id"], registro)
                if registro != anterior:
                    raise ValueError("ID repetido com dados diferentes")
            except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as erro:
                raise ValueError(f"Linha {numero}: evento inválido ou conflitante.") from erro
    return sorted(eventos.values(), key=lambda item: (item[0], item[1]["id"]))


def triar(eventos, janela, minimo):
    falhas = defaultdict(deque)
    casos = []
    for instante, evento in eventos:
        chave = (evento["host"], evento["user"])
        fila = falhas[chave]
        while fila and instante - fila[0][0] > janela:
            fila.popleft()
        if evento["outcome"] == "failure":
            fila.append((instante, evento))
            continue
        if len(fila) >= minimo:
            evidencias = [falha for _, falha in fila] + [evento]
            id_caso = hashlib.sha256(evento["id"].encode("utf-8")).hexdigest()
            casos.append({
                "id": id_caso, "host": chave[0], "usuario": chave[1],
                "prioridade": "alta", "status": "aberto",
                "motivo": f"{len(fila)} falhas seguidas de sucesso na janela configurada",
                "ultimo_evento": evento["timestamp"], "evidencias": evidencias,
                "intervalo_entre_evidencias_segundos": (instante - fila[0][0]).total_seconds(),
            })
        del falhas[chave]
    return {"eventos_unicos": len(eventos), "total_casos": len(casos),
            "janela_segundos": int(janela.total_seconds()), "minimo_falhas": minimo,
            "casos": list(reversed(casos))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eventos", type=Path)
    parser.add_argument("--formato", choices=("normalizado", "wazuh"), default="normalizado")
    parser.add_argument("--janela-minutos", type=int, default=10)
    parser.add_argument("--minimo-falhas", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.janela_minutos <= 1440 or args.minimo_falhas < 1:
        parser.error("Informe uma janela entre 1 e 1440 minutos e um mínimo positivo.")
    try:
        eventos = carregar_eventos(args.eventos, args.formato)
    except (OSError, ValueError) as erro:
        parser.exit(1, f"Falha ao reproduzir eventos: {erro}\n")
    resultado = triar(eventos, timedelta(minutes=args.janela_minutos), args.minimo_falhas)
    print(json.dumps(resultado, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
