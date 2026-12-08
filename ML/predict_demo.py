from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import pandas as pd
from train_model import carregar

BASE = Path(__file__).resolve().parent
MODELO = BASE / "output" / "model.joblib"
SEED = 42


def main() -> None:
    parser = argparse.ArgumentParser(description="Demonstração com o conjunto KDDTest+.")
    parser.add_argument("--trust-local-model", action="store_true",
                        help="Confirma que o model.joblib foi gerado por um treino confiável.")
    args = parser.parse_args()
    if not MODELO.exists():
        raise SystemExit("Modelo não encontrado. Rode antes: python ML/train_model.py")
    if not args.trust_local_model:
        parser.error("Use --trust-local-model somente com um modelo de procedência conhecida.")
    teste = carregar("KDDTest+.txt")
    pacote = joblib.load(MODELO)
    pipeline, threshold, features = (
        pacote["pipeline"], pacote["threshold"], pacote["features"]
    )

    amostra = pd.concat(
        [
            teste[teste["categoria"] == cat].sample(1, random_state=SEED)
            for cat in ["Normal", "DoS", "Probe", "R2L", "U2R"]
            if (teste["categoria"] == cat).any()
        ]
    )
    prob = pipeline.predict_proba(amostra[features])[:, 1]

    print("=== SOC Sentinel: demo do classificador (registros reais do KDDTest+) ===\n")
    print(f"{'Categoria':<9} {'Rótulo real':<18} {'Score':<10} {'Decisão':<8} Correto?")
    print("-" * 58)
    for (_, linha), p in zip(amostra.iterrows(), prob):
        decisao = "ATAQUE" if p >= threshold else "normal"
        correto = (p >= threshold) == bool(linha["alvo"])
        print(f"{linha['categoria']:<9} {linha['label']:<18} {p:<10.1%} "
              f"{decisao:<8} {'sim' if correto else 'NÃO'}")
    print(f"\nThreshold de decisão: {threshold:.3f}")


if __name__ == "__main__":
    main()
