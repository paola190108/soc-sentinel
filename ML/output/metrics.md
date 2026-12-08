| Modelo | Threshold | Acurácia | Precisão | Recall | F1 | ROC-AUC | AP |
|---|---|---|---|---|---|---|---|
| Random Forest (threshold do treino) | 0.212 | 85.0% | 96.1% | 76.7% | 0.853 | 0.962 | 0.965 |
| Random Forest (0,5) | 0.5 | 77.7% | 96.9% | 62.9% | 0.763 | 0.962 | 0.965 |
| Regressão logística (0,5) | 0.5 | 75.4% | 91.8% | 62.4% | 0.743 | 0.793 | 0.866 |
| Regressão logística (threshold do treino) | 0.149 | 78.2% | 90.8% | 68.7% | 0.782 | 0.793 | 0.866 |

| Grupo (KDDTest+) | Registros | Classificados corretamente |
|---|---|---|
| DoS | 7460 | 89.8% |
| Probe | 2421 | 96.7% |
| R2L | 2885 | 26.6% |
| U2R | 67 | 52.2% |
| Normal (aceitos como normal) | 9711 | 95.9% |
| ataques_vistos_no_treino | 9083 | 83.1% |
| ataques_inéditos_no_teste | 3750 | 61.3% |
