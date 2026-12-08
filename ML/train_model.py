import json
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.preprocessing import OneHotEncoder, StandardScaler

plt.switch_backend("Agg")  # gera imagens sem precisar de interface gráfica

SEED = 42
BASE = Path(__file__).resolve().parent
DATA_DIR = BASE / "data"
OUT_DIR = BASE / "output"

COLUNAS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files",
    "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty",
]
CATEGORICAS = ["protocol_type", "service", "flag"]
FEATURES = [c for c in COLUNAS if c not in ("label", "difficulty")]
NUMERICAS = [c for c in FEATURES if c not in CATEGORICAS]

# Mapeamento padrão dos rótulos do NSL-KDD para as 4 categorias de ataque.
CATEGORIAS = {
    "DoS": {"back", "land", "neptune", "pod", "smurf", "teardrop", "apache2",
            "udpstorm", "processtable", "worm", "mailbomb"},
    "Probe": {"satan", "ipsweep", "nmap", "portsweep", "mscan", "saint"},
    "R2L": {"guess_passwd", "ftp_write", "imap", "phf", "multihop",
            "warezmaster", "warezclient", "spy", "xlock", "xsnoop",
            "snmpguess", "snmpgetattack", "httptunnel", "sendmail", "named"},
    "U2R": {"buffer_overflow", "loadmodule", "rootkit", "perl", "sqlattack",
            "xterm", "ps"},
}


def categoria(rotulo: str) -> str:
    if rotulo == "normal":
        return "Normal"
    for nome, rotulos in CATEGORIAS.items():
        if rotulo in rotulos:
            return nome
    return "Outro"


def carregar(arquivo: str) -> pd.DataFrame:
    caminho = DATA_DIR / arquivo
    if not caminho.is_file():
        raise SystemExit(
            f"Arquivo não encontrado: {caminho}. Baixe o NSL-KDD (UNB/CIC)."
        )
    df = pd.read_csv(caminho, header=None)
    if df.shape[1] != len(COLUNAS) or df.isna().any().any():
        raise SystemExit(f"Formato NSL-KDD inválido: {caminho}")
    df.columns = COLUNAS
    df["alvo"] = (df["label"] != "normal").astype(int)
    df["categoria"] = df["label"].map(categoria)
    return df


def modelo_rf() -> Pipeline:
    pre = ColumnTransformer(
        [("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAS)],
        remainder="passthrough",
    )
    rf = RandomForestClassifier(
        n_estimators=300, oob_score=True, random_state=SEED, n_jobs=-1
    )
    return Pipeline([("pre", pre), ("rf", rf)])


def modelo_baseline() -> Pipeline:
    pre = ColumnTransformer(
        [
            ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAS),
            ("num", StandardScaler(), NUMERICAS),
        ]
    )
    return Pipeline([("pre", pre), ("lr", LogisticRegression(max_iter=1000))])


def escolher_threshold(y: np.ndarray, prob: np.ndarray, beta: float = 2.0) -> float:
    """Threshold que maximiza F-beta (beta=2 privilegia recall) no treino."""
    prec, rec, thr = precision_recall_curve(y, prob)
    prec, rec = prec[:-1], rec[:-1]
    fbeta = (1 + beta**2) * prec * rec / np.maximum(beta**2 * prec + rec, 1e-12)
    return float(thr[int(np.argmax(fbeta))])


def metricas(y: np.ndarray, prob: np.ndarray, thr: float) -> dict:
    pred = (prob >= thr).astype(int)
    return {
        "threshold": round(float(thr), 3),
        "acuracia": float(accuracy_score(y, pred)),
        "precisao": float(precision_score(y, pred)),
        "recall": float(recall_score(y, pred)),
        "f1": float(f1_score(y, pred)),
        "roc_auc": float(roc_auc_score(y, prob)),
        "average_precision": float(average_precision_score(y, prob)),
        "falsos_negativos": int(((pred == 0) & (y == 1)).sum()),
        "falsos_positivos": int(((pred == 1) & (y == 0)).sum()),
    }


def recall_por_grupo(df: pd.DataFrame, pred: np.ndarray) -> dict:
    df = df.assign(pred=pred)
    saida = {}
    for cat in ["DoS", "Probe", "R2L", "U2R"]:
        sub = df[df["categoria"] == cat]
        saida[cat] = {"n": len(sub), "detectados": float(sub["pred"].mean())}
    normais = df[df["categoria"] == "Normal"]
    saida["Normal (aceitos como normal)"] = {
        "n": len(normais),
        "detectados": float(1 - normais["pred"].mean()),
    }
    return saida


def main() -> None:
    OUT_DIR.mkdir(exist_ok=True)
    print("Carregando dataset...")
    treino = carregar("KDDTrain+.txt")
    teste = carregar("KDDTest+.txt")
    x_tr, y_tr = treino[FEATURES], treino["alvo"].to_numpy()
    x_te, y_te = teste[FEATURES], teste["alvo"].to_numpy()

    print("Treinando Random Forest (pré-processamento dentro do Pipeline)...")
    rf = modelo_rf().fit(x_tr, y_tr)
    oob_prob = rf.named_steps["rf"].oob_decision_function_[:, 1]
    threshold = escolher_threshold(y_tr, oob_prob)
    prob_te = rf.predict_proba(x_te)[:, 1]
    pred_te = (prob_te >= threshold).astype(int)

    print("Treinando baseline (regressão logística)...")
    lr = modelo_baseline()
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    prob_lr_cv = cross_val_predict(lr, x_tr, y_tr, cv=cv, method="predict_proba")[:, 1]
    threshold_lr = escolher_threshold(y_tr, prob_lr_cv)
    lr.fit(x_tr, y_tr)
    prob_lr = lr.predict_proba(x_te)[:, 1]

    resultados = {
        "random_forest": metricas(y_te, prob_te, threshold),
        "random_forest_threshold_0.5": metricas(y_te, prob_te, 0.5),
        "regressao_logistica_threshold_0.5": metricas(y_te, prob_lr, 0.5),
        "regressao_logistica_threshold_treino": metricas(y_te, prob_lr, threshold_lr),
    }

    # Ataques vistos x nunca vistos no treino (KDDTest+ tem ataques novos).
    ataque_te = teste["alvo"] == 1
    inedito = ~teste["label"].isin(set(treino["label"])) & ataque_te
    visto = ataque_te & ~inedito
    grupos = {
        "ataques_vistos_no_treino": {
            "n": int(visto.sum()), "detectados": float(pred_te[visto.to_numpy()].mean())
        },
        "ataques_inéditos_no_teste": {
            "n": int(inedito.sum()), "detectados": float(pred_te[inedito.to_numpy()].mean())
        },
    }
    por_categoria = recall_por_grupo(teste, pred_te)

    # Diagnóstico (NÃO usado para escolher o threshold): trade-off no teste.
    diagnostico = {
        f"{t:.1f}": {
            k: v for k, v in metricas(y_te, prob_te, t).items()
            if k in ("precisao", "recall", "f1")
        }
        for t in (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7)
    }

    saida = {
        "dataset": {"treino": len(treino), "teste": len(teste),
                    "ataques_teste": int(ataque_te.sum())},
        "versoes": {"scikit-learn": sklearn.__version__, "pandas": pd.__version__},
        "oob_score_treino": float(rf.named_steps["rf"].oob_score_),
        "resultados_teste": resultados,
        "deteccao_por_categoria": por_categoria,
        "deteccao_vistos_vs_ineditos": grupos,
        "diagnostico_threshold_no_teste_NAO_usado_para_escolha": diagnostico,
    }
    (OUT_DIR / "metrics.json").write_text(
        json.dumps(saida, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # ---- tabela em markdown para colar no README ----
    linhas = [
        "| Modelo | Threshold | Acurácia | Precisão | Recall | F1 | ROC-AUC | AP |",
        "|---|---|---|---|---|---|---|---|",
    ]
    nomes = {
        "random_forest": "Random Forest (threshold do treino)",
        "random_forest_threshold_0.5": "Random Forest (0,5)",
        "regressao_logistica_threshold_0.5": "Regressão logística (0,5)",
        "regressao_logistica_threshold_treino": "Regressão logística (threshold do treino)",
    }
    for chave, m in resultados.items():
        linhas.append(
            f"| {nomes[chave]} | {m['threshold']} | {m['acuracia']:.1%} | "
            f"{m['precisao']:.1%} | {m['recall']:.1%} | {m['f1']:.3f} | "
            f"{m['roc_auc']:.3f} | {m['average_precision']:.3f} |"
        )
    linhas += ["", "| Grupo (KDDTest+) | Registros | Classificados corretamente |", "|---|---|---|"]
    for nome, g in {**por_categoria, **grupos}.items():
        linhas.append(f"| {nome} | {g['n']} | {g['detectados']:.1%} |")
    (OUT_DIR / "metrics.md").write_text("\n".join(linhas) + "\n", encoding="utf-8")

    # ---- gráficos ----
    cm = confusion_matrix(y_te, pred_te)
    plt.figure(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=["Normal", "Ataque"], yticklabels=["Normal", "Ataque"])
    plt.title(f"Matriz de confusão (KDDTest+, threshold {threshold:.2f})")
    plt.ylabel("Real")
    plt.xlabel("Previsto")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confusion_matrix.png", dpi=150)
    plt.close()

    nomes_feat = [
        n.replace("cat__", "").replace("remainder__", "")
        for n in rf[:-1].get_feature_names_out()
    ]
    imp = pd.Series(rf.named_steps["rf"].feature_importances_, index=nomes_feat)
    top10 = imp.nlargest(10)
    plt.figure(figsize=(8, 5))
    sns.barplot(x=top10.values, y=top10.index, hue=top10.index,
                palette="viridis", legend=False)
    plt.title("Top 10 features mais importantes")
    plt.xlabel("Importância")
    plt.ylabel("Atributo")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "feature_importance.png", dpi=150)
    plt.close()

    cats = ["DoS", "Probe", "R2L", "U2R"]
    plt.figure(figsize=(6, 4))
    valores = [por_categoria[c]["detectados"] * 100 for c in cats]
    sns.barplot(x=cats, y=valores, hue=cats, palette="mako", legend=False)
    plt.ylim(0, 100)
    plt.ylabel("Ataques detectados (%)")
    plt.title("Detecção por categoria de ataque (KDDTest+)")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "recall_por_categoria.png", dpi=150)
    plt.close()

    joblib.dump(
        {"pipeline": rf, "threshold": threshold, "features": FEATURES,
         "sklearn_version": sklearn.__version__},
        OUT_DIR / "model.joblib",
    )

    m = resultados["random_forest"]
    print(f"\nThreshold (escolhido no treino): {threshold:.3f}")
    print(f"Acurácia {m['acuracia']:.1%} | Precisão {m['precisao']:.1%} | "
          f"Recall {m['recall']:.1%} | F1 {m['f1']:.3f} | ROC-AUC {m['roc_auc']:.3f}")
    print(f"Falsos negativos: {m['falsos_negativos']} | falsos positivos: {m['falsos_positivos']}")
    print(f"\nArquivos gerados em {OUT_DIR}")


if __name__ == "__main__":
    main()
