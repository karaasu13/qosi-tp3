# Painel Streamlit: de onde vem cada gráfico

O painel (`monitor/painel.py`) não guarda dados numa base de dados: a cada atualização (2 s por omissão) lê as fontes abaixo e calcula as taxas com a diferença entre duas leituras seguidas do mesmo contador (Δ), a dividir pelo tempo entre elas (Δt). É o mesmo que o `rate()` do Prometheus faria. Por isso, nesta tabela, a coluna «Equivalente PromQL» mostra a query que se escreveria no Grafana para o mesmo gráfico. As contas estão em `monitor/fontes.py` e têm testes em `testes/test_painel.py`.

## Fontes

| Fonte | Onde | O que é |
|---|---|---|
| Exportador | `monitor/exportador.py`, `http://<vm>:9101/metrics` | Contadores lidos na hora do pedido: `nft` (firewall), `tc -s` (filtros do classifier e do policer, classes HTB do scheduler, qdisc do gargalo), `/sys/class/net/*/statistics` dentro de cada VNF, `ovs-ofctl dump-flows` (ovs-sn) e `meter-stats` (sw-acesso) |
| Controlador | `controlador/controlador.py`, `http://<vm>:9102/estado` | Parâmetros de QoS atuais, bloqueios A1, limites A2 e sessões (JSON) |
| Eventos | `/tmp/qosi/eventos.jsonl` | Uma linha por ação do controlador (A1, A2, ajuste de QoS) e do gestor de sessões |
| Resultados | `resultados/*/resumo.csv` | Medições das experiências (`make cenario`, `make experiencias`) |

## Página «Ao vivo»

| Gráfico | Métrica (exportador) | Cálculo | Equivalente PromQL |
|---|---|---|---|
| Cadeia animada: pacotes/s por cima de cada nó | VNFs: `qosi_vnf_pacotes_total{vnf,sentido="tx"}`; ovs-sn: `qosi_ovs_pacotes_total{entrada="r2",acao="encaminha"}`; gargalo: `qosi_gargalo_pacotes_total{sentido="descendente"}` | Δpacotes / Δt (nas VNFs, soma das duas interfaces) | `sum by (vnf) (rate(qosi_vnf_pacotes_total{sentido="tx"}[10s]))` |
| Cadeia animada: descartados/s (pontos vermelhos) e motivo | fw: `qosi_fw_pacotes_total{contador=~"invalidos|bloqueados|sem_sessao|sessao_terminada"}`; po: `qosi_regra_descartes_total{vnf="po"}`; sc: `qosi_sc_descartes_total`; gargalo: `qosi_gargalo_descartes_total`; A1: `qosi_ovs_pacotes_total{acao="drop"}`; A2: `qosi_a2_meter_descartes_total` | Δdescartes / Δt; o motivo é o contador com a maior taxa | `rate(qosi_sc_descartes_total[10s])` (e um por cada nó) |
| Cadeia animada: cor dos pontos | `qosi_sc_pacotes_total{classe}` | Proporção dos pacotes/s de cada classe à saída do scheduler (só a partir do classifier) | `rate(qosi_sc_pacotes_total[10s])` |
| Débito por classe (Mbit/s) | `qosi_sc_bytes_total{classe}` | Δbytes × 8 / Δt / 10⁶ | `rate(qosi_sc_bytes_total[10s]) * 8 / 1e6` |
| Descartes por classe (pacotes/s) | `qosi_regra_descartes_total{vnf="po",regra}` (regra → classe: ef→EF, af41→AF4, le_cli_bulk*→LE) + `qosi_sc_descartes_total{classe}` | (Δdescartes no policer + Δdescartes no scheduler) / Δt | `rate(qosi_sc_descartes_total[10s]) + sum by (classe) (rate(qosi_regra_descartes_total{vnf="po"}[10s]))` |
| Perdas por classe (%) | as mesmas + `qosi_sc_pacotes_total{classe}` | 100 × descartes / (enviados + descartes), por classe | `100 * D / (rate(qosi_sc_pacotes_total[10s]) + D)`, com D = descartes da linha de cima |
| Atraso de fila por classe no scheduler (ms) | `qosi_sc_fila_bytes{classe}` (gauge) e `qosi_sc_bytes_total{classe}` | bytes em fila × 8 / débito de saída da classe (o tempo que a classe leva a escoar a fila) | `qosi_sc_fila_bytes * 8 / rate(qosi_sc_bytes_total[10s]) * 1000` |
| Atraso de fila no gargalo (ms) | `qosi_gargalo_fila_bytes{sentido="descendente"}` (gauge) | bytes em fila × 8 / 10 Mbit/s (como em `testes/trafego.py`) | `qosi_gargalo_fila_bytes{sentido="descendente"} * 8 / 10e6 * 1000` |
| Descartes por nó da cadeia (pacotes/s) | os contadores de descartes de cada nó (ver a 2.ª linha) | Δdescartes / Δt, empilhado por nó | um `rate()` por nó |
| Controlador: parâmetros de QoS | `/estado` → `parametros` (EF, AF4, BE, LE, bulk/cliente, em Mbit/s) | Valor lido a cada atualização (degraus quando o controlador muda) | `qosi_ctl_parametro_mbps` (em `:9102/metrics`) |
| Controlador: ações (linhas verticais) | `eventos.jsonl`, tipos `a1_bloqueio`, `a1_fim`, `a2_limite`, `a2_fim`, `qos` | Hora de cada evento; a descrição aparece ao passar o rato | Anotações do Grafana a partir dos eventos |
| Cabeçalho: sessões, mitigações A1/A2 | `/estado` → `sessoes`, `contagem` (sem controlador: `qosi_fw_sessoes_ativas`) | Valor atual | `qosi_ctl_sessoes_ativas`, `qosi_ctl_mitigacoes_total` |

Notas para a defesa:

- **O que é ao vivo e o que é medido nas experiências.** O atraso ao vivo é o atraso de fila (scheduler e gargalo), calculado a partir da ocupação das filas. O atraso fim a fim, o jitter e as perdas do VoIP (irtt) e o tempo de resposta da web (curl) só existem durante as experiências e aparecem na página de resultados.
- **Os encaminhados das VNFs contam os dois sentidos.** A fw e o cl veem também o tráfego ascendente; o po e o sc só veem o descendente, porque o ascendente não passa por eles.
- **Contadores que voltam a zero.** Quando uma VNF é reconfigurada, os contadores recomeçam. Uma diferença negativa não dá taxa nenhuma, tal como o `rate()` do Prometheus trata um reset.

## Página «Controlador e sessões»

| Elemento | Origem |
|---|---|
| Tabela de parâmetros (atual, C2, medido) | `/estado` → `parametros`, `base`, `taxas_mbps` |
| Bloqueios A1, clientes limitados (A2), sessões | `/estado` → `bloqueios`, `limitados`, `sessoes` |
| Lista de eventos | `eventos.jsonl` (últimos 500, filtráveis por tipo) |

## Página «Resultados das experiências»

| Gráfico | Origem | Cálculo |
|---|---|---|
| `make cenario` (C0–C3) | `resultados/<data>/resumo.csv`, uma linha por execução | Média das repetições de cada configuração |
| `make experiencias` (E2–E7) | `resultados/exp-<data>/<experiência>/resumo.csv` | Média e IC 95 % (t de Student), já calculados pelo `testes/experiencias.py`; na E2, uma linha por configuração ao longo da carga |
