# SOC Sentinel

Laboratório defensivo com Wazuh e uma ferramenta de triagem de alertas de autenticação. A triagem reúne falhas seguidas de sucesso para o mesmo host e usuário, guarda as evidências e explica a prioridade. O experimento de ML no NSL-KDD tem avaliação própria.

## Demo de triagem

Requer Python 3.14. Na raiz do projeto, rode:

```text
python ML/triage.py demo/auth-events.jsonl
```

O comando usa apenas a biblioteca padrão. O exemplo tem seis eventos únicos, uma cópia duplicada e dois hosts. A fila contém um caso de prioridade alta no host `dev-01`, com três falhas e um sucesso em 180 segundos. O outro host teve uma falha isolada seguida de sucesso. Repetir o comando gera a mesma saída e o mesmo identificador de caso.

A prioridade é um sinal para investigação. A regra pode gerar falsos positivos e cobre somente a sequência descrita. O intervalo entre evidências mede a duração da sequência no log. A saída é uma fila JSON calculada a cada replay, com status inicial aberto. Os parâmetros `--janela-minutos` e `--minimo-falhas` ajustam a regra.

## Laboratório Wazuh

Use o [procedimento oficial de instalação](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) para os pré-requisitos de Docker, memória e configuração do kernel. O arquivo de sobreposição exige Compose 2.24.4 ou mais recente. O laboratório usa a tag `v4.14.11` do Compose upstream e publica as portas do dashboard, indexador e registro/recepção de agentes em loopback.

```powershell
git clone --depth 1 --branch v4.14.11 https://github.com/wazuh/wazuh-docker.git wazuh/upstream
Set-Location wazuh/upstream/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose -f docker-compose.yml -f ../../compose.loopback.yml config --quiet
docker compose -f docker-compose.yml -f ../../compose.loopback.yml up -d
docker compose -f docker-compose.yml -f ../../compose.loopback.yml ps
```

Use a configuração apenas numa estação de laboratório. Troque as [credenciais padrão de todos os componentes aplicáveis](https://documentation.wazuh.com/current/deployment-options/docker/changing-default-password.html) antes de cadastrar agentes ou importar dados. Mantenha os arquivos de credenciais e chaves na cópia local ignorada em `wazuh/upstream/`. Cadastre um agente no dashboard e confirme que está ativo antes do teste. O endereço do Manager deve ser alcançável pelo agente dentro do laboratório. Com o bind de loopback isso pressupõe que o agente rode no próprio host e consiga alcançar as portas locais. O Compose e a instalação precisam ser validados no host Docker que será usado na demo.

### Resumo do indexador

No indexador, crie uma conta de serviço e dê a ela somente a ação de leitura necessária para buscar em `wazuh-alerts-*`, sem permissão de escrita ou administração. A URL deve usar o nome ou IP presente no certificado do indexador. Se configurar um nome local para o certificado, faça-o resolver para o loopback no host de execução. Use a raiz da CA gerada pelo Compose.

Na raiz do projeto, com as dependências instaladas:

```powershell
$env:WAZUH_INDEXER_URL = 'https://nome-do-certificado:9200'
$env:WAZUH_CA_CERT = (Resolve-Path 'wazuh/upstream/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem').Path
$env:INDEXER_USER = 'soc_alert_reader'
$env:INDEXER_PASSWORD = Read-Host 'Senha da conta de leitura' -MaskInput
try {
    python ML/analyze_alerts.py --hours 24
} finally {
    Remove-Item Env:INDEXER_PASSWORD
}
```

O resumo agrega severidade, regras, agentes e técnicas MITRE. O comando diferencia resposta vazia, erro de transporte, credenciais recusadas e resposta incompleta. Confirme a identidade e o escopo da conta no seu laboratório.

### Reproduzir alertas do Wazuh na triagem

Em um laboratório autorizado, exporte eventos relevantes como JSON Lines do `alerts.json` do Manager em um caminho local protegido. Para uma demonstração compartilhável, use os eventos sintéticos acima. A entrada Wazuh reconhece os grupos `authentication_failed` e `authentication_success` e usa o usuário extraído pelo decodificador. Eventos de outros grupos e eventos sem usuário são ignorados. Confira os grupos e campos que o decodificador do seu agente realmente emite.

```text
python ML/triage.py --formato wazuh /caminho/local/alerts.json
```

## Experimento de ML

### Instalação e execução

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
```

No Linux, o executável correspondente é `.venv/bin/python`. Baixe `KDDTrain+.txt` e `KDDTest+.txt` da [página do NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) e coloque-os em `ML/data/`. Com o Python do ambiente virtual:

```text
python ML/train_model.py
python ML/predict_demo.py --trust-local-model
```

O treino gera as tabelas de métricas, os gráficos e o modelo em `ML/output/`. Use a opção da demo somente com um modelo gerado localmente ou cuja procedência tenha sido verificada. O carregamento via Joblib executa a desserialização de objetos Python. Os escores do modelo são usados como ranking e limiar, sem uma etapa de calibração de probabilidades.

### Avaliação

A divisão oficial do NSL-KDD separa treino e teste. O pré-processamento é ajustado no treino. O Random Forest escolhe o limiar pelas predições out-of-bag. A regressão logística também seleciona um limiar que maximiza F2, usando predições fora da dobra de cinco partições estratificadas do treino. Os resultados com limiar 0,5 continuam disponíveis para ambos. O conjunto de teste é usado para medir os resultados. AP significa precisão média (`average_precision_score`).

No [novo treino com o NSL-KDD](ML/output/metrics.md), o Random Forest com limiar 0,212 atingiu 96,1% de precisão e 76,7% de recall no teste oficial, com 395 falsos positivos e 2.989 falsos negativos. O recall em R2L foi de 26,6%. A regressão logística com limiar 0,149 atingiu 90,8% de precisão e 68,7% de recall.

O NSL-KDD é um benchmark histórico. Os atributos do modelo diferem dos campos dos alertas Wazuh. Para testar ML na fila de triagem, o próximo experimento precisa de dados rotulados com atributos disponíveis no fluxo real, avaliação por tempo ou família e comparação com a regra sob o mesmo orçamento de alertas.

## Verificações

### Teste de integração no Fedora

Com o agente e o Manager Wazuh 4.14.11, foram enviadas ao journal do Fedora
cinco mensagens simuladas de autenticação SSH. O Manager registrou cinco
alertas. A triagem reuniu três falhas seguidas de sucesso para o mesmo usuário
em um caso com quatro evidências. O sucesso isolado do usuário de controle
não abriu caso. Os quatro alertas da sequência também foram conferidos no
Dashboard. Os sete testes automatizados passaram no Fedora.

```text
python -m unittest discover -s tests -v
```

O workflow [Checks](.github/workflows/checks.yml) roda testes, auditoria de dependências e Gitleaks ao publicar o código no GitHub. As dependências diretas estão fixadas. Para registrar também as transitivas do ambiente usado na apresentação, exporte `python -m pip freeze` após instalar e validar as dependências numa venv limpa.

## Licença

[MIT](LICENSE).
