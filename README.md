# TP3 QoSI — Monitorização e Controlo de QoS via VNFs

Qualidade de Serviço na Internet, MEI, Universidade do Minho, 2026/27 — Grupo 10: George Corbu, Gonçalo Silva e Simão Campos.

Vídeo de demonstração: https://youtu.be/O2YW6fjmySo. O relatório final foi entregue à parte, em PDF.

Cadeia de VNFs em contentores Docker, encadeadas por regras OpenFlow num Open vSwitch, numa rede emulada no CORE:

```
Firewall → Classifier → Policer → Scheduler → gargalo      (Monitor e controlador fora do caminho)
```

## Ambiente

Tudo corre numa VM Ubuntu 24.04 criada pelo Vagrant (VirtualBox), igual para os três.

| Componente | Versão |
|---|---|
| CORE | 9.2.1 (pacote .deb oficial, venv em `/opt/core/venv`) |
| Open vSwitch | o do Ubuntu 24.04 (3.3) |
| Docker | `docker.io` do Ubuntu |
| Ferramentas | iperf3, irtt, hping3, nmap, Scapy, tcpdump/tshark |

No `core.conf` fica `ovs = 1`, por isso os switches do CORE (incluindo os criados no GUI) são bridges OVS.

### Primeira vez

```bash
git clone https://github.com/karaasu13/qosi-tp3.git
cd qosi-tp3
make up                          # = vagrant up (~10 min na 1.ª vez)
make verificar teste
```

Com pouca RAM: `QOSI_MEM=3072 QOSI_CPUS=2 vagrant up`.

### No dia a dia

O `Makefile` funciona no host e na VM: no host cada comando é corrido dentro da VM por `vagrant ssh`, por isso não é preciso entrar nela.

```bash
make            # lista os comandos
make topologia  # cria a topologia completa e testa
make gui        # abre o core-gui no teu ecrã, já dentro da sessão
make parar
```

O `make gui` usa X11 por SSH: no host é preciso ter o `xauth` (Arch: `xorg-xauth`) e um servidor X (XWayland serve).

## Cadeia mínima (validação do ambiente)

`topologias/cadeia_minima.py` monta no CORE um servidor, um cliente, um switch OVS e uma VNF em Docker com duas interfaces. O OVS não aprende MACs: o tráfego só passa porque as regras por `in_port` o obrigam a atravessar a VNF.

```
srv 10.0.0.1 ── OVS ── cli 10.0.0.2
                 │ │
              eth0 eth1
               [ vnf1 ]   tc: eth0 ⇄ eth1 (mirred), remarca UDP:7000 → EF
```

`make teste` verifica:

1. ping cli → srv;
2. os contadores `tc` da VNF sobem nos dois sentidos (o tráfego passa mesmo por ela);
3. UDP para a porta 7000 chega ao cliente com DSCP EF (`tos 0xb8`), remarcado pela VNF;
4. iperf3 TCP;
5. sem as regras da VNF não há caminho; repostas, volta a haver.

Saída esperada:

```
  [  OK  ] ping cli → srv através da VNF
  [  OK  ] tráfego atravessa a VNF (contadores tc)
  [  OK  ] VNF remarca UDP:7000 para EF (DSCP 46)
  [  OK  ] iperf3 TCP cli → srv
  [  OK  ] sem regras para a VNF o tráfego não passa
  [  OK  ] regras repostas, ping volta a funcionar

CADEIA MÍNIMA: OK
```

A topologia fica guardada em `resultados/cadeia_minima.xml` e pode abrir-se no GUI.

## Topologia completa

`make topologia` cria no `core-daemon` a topologia da proposta e deixa-a a correr (sessão 10):

```
srv-voip  ─┐                                                       ┌─ cli-voip
srv-video ─┤                    nó de serviço (ovs-sn)             ├─ cli-video
srv-web   ─┼─ r1 ── r2 ── [ fw → cl → po → sc ] ══ sw-acesso ──────┼─ cli-web
atacante  ─┘  core   borda                    gargalo 10 Mbit/s    └─ cli-bulk1..3
```

| Rede | Endereços |
|---|---|
| Servidores (uma sub-rede cada, r1 = .1) | srv-voip 10.1.1.10, srv-video 10.1.2.10, srv-web 10.1.3.10, atacante 10.1.9.66 |
| r1 ↔ r2 | 10.255.0.1/30 ↔ 10.255.0.2/30 |
| Acesso (r2 = gateway 10.0.0.1) | cli-voip .11, cli-video .12, cli-web .13, cli-bulk1–3 .21–.23 |

- **Descendente** (servidores → clientes): r2 → fw → cl → po → sc → gargalo.
- **Ascendente**: gargalo → cl → fw → r2 (sem policiamento nem agendamento).
- As VNFs estão em **modo transparente** (`vnf-transparente`, dentro da imagem). As funções de cada VNF são acrescentadas por cima deste modo, com filtros `tc` ou regras `nft`.
- O gargalo é um FIFO (`tbf`) de 10 Mbit/s nos dois sentidos, com fila de ~150 ms (configuração C0).

No fim corre um auto-teste: pings dos clientes a todos os servidores, contadores das 4 VNFs (confirma o caminho em cada sentido) e iperf3 a passar no gargalo.

**Ver no GUI:** `make gui` (cria a sessão se ainda não existir e entra nela). Dá para abrir terminais nos nós (duplo clique) e correr `tcpdump`, `ping`, `iperf3`, etc.

**Desligar:** `make parar`.

> Notas sobre VNFs transparentes no CORE (o script já trata disto, em `topologias/ovs_util.py`):
> - As regras OpenFlow têm de estar instaladas **antes** de a VNF começar a reencaminhar; com a regra NORMAL por omissão, as duas interfaces da VNF no mesmo switch formam um ciclo L2.
> - O CORE liga cada interface ao switch através de uma bridge ptp intermédia que aprende MACs. Se um MAC for aprendido do lado errado (o que acontecia no arranque com o IPv6 dos clientes), essa bridge passa a deitar fora o tráfego para esse cliente. Por isso as bridges ptp passam a "fios" (porta A ⇄ porta B) e o IPv6 é desligado nas interfaces do host e dentro das VNFs.

## Tráfego e medição (baselines C0/C1)

`make cenario` (ou `make baseline` para C0 e C1 seguidos) lança as 4 classes ao mesmo tempo, todas no sentido descendente, e mede cada uma:

| Classe | Origem → destino | Ferramenta | Métricas |
|---|---|---|---|
| VoIP | srv-voip → cli-voip | `irtt`, 20 ms / 172 B | atraso num sentido p50/p95/p99, jitter, perdas |
| Vídeo | srv-video → cli-video | `iperf3` TCP a 4 Mbit/s | débito, retransmissões |
| Web | srv-web → cli-web | `curl` de 100 KB a cada 0,5 s | tempo de resposta p50/p95 |
| Bulk | srv-web → cli-bulk1–3 | `iperf3` TCP, 2 fluxos cada | débito total, equidade (Jain) |

Também regista a fila do gargalo a cada 0,2 s (ocupação em ms e descartes). Os nós partilham o relógio da VM, por isso o atraso num só sentido do `irtt` é exato.

| Config | Gargalo |
|---|---|
| C0 | HTB 10 Mbit/s + FIFO longa (~150 ms), sem QoS |
| C1 | HTB 10 Mbit/s + `fq_codel` |

```bash
make baseline                         # C0 e C1, 30 s cada
make baseline DURACAO=60 REP=5        # 5 execuções de 60 s, como nas experiências finais
make cenario CONFIG=C1 DURACAO=60
```

Os resultados ficam em `resultados/<data>/`: `resumo.csv` (uma linha por execução), `fila.csv` e os JSON de cada ferramenta. No fim aparece uma tabela comparativa.

## VNFs (configuração C2)

`make cadeia` liga as funções nas 4 VNFs (`make transparente` volta a pô-las só a reencaminhar). Cada função é um script dentro da imagem (`vnf/bin/`), copiado para os contentores sempre que se muda de modo, por isso não é preciso recriar a topologia quando uma VNF é alterada.

| VNF | Script | O que faz | Valores iniciais |
|---|---|---|---|
| fw | `vnf-firewall` | bridge `br0` + nftables (família bridge, conntrack), política drop: só passam ligações começadas pelos clientes e as respostas | rede dos clientes 10.0.0.0/24 |
| cl | `vnf-classifier` | `tc flower` + `pedit`: DSCP pela origem (VoIP→EF, vídeo→AF41, web→BE, bulk→LE); apaga o DSCP marcado pelos hosts | — |
| po | `vnf-policer` | `tc police`: EF acima do débito é descartado; excesso de vídeo remarcado AF42; bulk limitado por cliente | EF 1 Mbit/s, vídeo 5 Mbit/s, bulk 3 Mbit/s/cliente |
| sc | `vnf-scheduler` | HTB a 9,5 Mbit/s na saída para o gargalo: EF prioritário, AF4 5 Mbit/s, BE 2 Mbit/s, LE 0,5 Mbit/s, todos com empréstimo | — |

Os valores podem mudar-se por variável de ambiente (p. ex. `EF_RATE=2mbit vnf-policer` dentro do contentor). O controlador muda-os a quente, sem reiniciar a VNF: cada token bucket do policer tem um índice fixo (10 EF, 20 AF41, 30–32 bulk).

> A firewall usa uma bridge em vez de `tc mirred` porque o `tc` corre antes do netfilter e o nftables nunca veria os pacotes. Separar AF41 de AF42 por precedência de descarte no scheduler exigiria GRED com `dsmark`, que saiu do kernel na versão 6.3; AF42 fica como marca (visível nos contadores e para o controlador).

**Testes E1** (`make e1`, ou `make e1 VNF=fw,cl` para só algumas): firewall bloqueia o atacante e deixa passar os clientes; cada classe chega com o DSCP certo e o DSCP dos hosts é apagado; o policer corta EF, remarca o vídeo em excesso e limita o bulk; com o gargalo cheio o VoIP e o vídeo ficam protegidos e a fila sai do gargalo.

**Cenário C2:** `make cenario CONFIG=C2`, ou os três de seguida com `make cenario CONFIG=C0,C1,C2`.

## Controlo de acesso (firewall com sessões)

O tráfego bloqueado pela firewall não tem de vir de um atacante: pode ser só um cliente que ainda não iniciou sessão. Com `AUTENTICACAO=1`, a firewall passa a fazer **controlo de acesso**: um cliente da rede 10.0.0.0/24 só passa depois de iniciar sessão num **portal cativo**.

```
cliente ──HTTPS──▶ portal (r2, 10.0.0.1:8443) ──socket Unix──▶ gestor de sessões (host)
                                                                  │ nft add element
                                                                  ▼
                              fw: conjunto "autorizados" = { MAC . IP  timeout 120s }
```

| Peça | Onde | O que faz |
|---|---|---|
| `vnf-firewall` (`AUTENTICACAO=1`) | VNF fw | Só aceita clientes cujo par **MAC . IP** está no conjunto `autorizados`; o portal é a única coisa alcançável sem sessão. Cada pacote do cliente renova o elemento (inatividade). Quando a sessão acaba, as ligações já abertas também deixam de passar. |
| `acesso/portal.py` | r2 (gateway dos clientes) | Página de login em HTTPS (certificado auto-assinado em `/tmp/qosi/portal.crt`). Descobre o IP pela ligação e o MAC pela tabela ARP do r2, por isso um cliente não consegue abrir sessão por outro. |
| `acesso/sessoes.py` | host da VM | Confere as credenciais (Argon2id com m = 19 MiB, t = 2, p = 1 e sal aleatório, a configuração mínima recomendada no [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html); em `acesso/utilizadores.json`), cria a sessão e escreve no nftables da fw. Eventos em `/tmp/qosi/eventos.jsonl`. |
| `acesso/cliente.py` | clientes | `login`, `renovar`, `estado`, `logout`; com `--manter` fica a renovar a sessão. |

Uma sessão acaba por **logout**, **duração máxima** (900 s, renovável no portal), **inatividade** (120 s sem tráfego; quem apaga é o próprio nftables, por isso funciona mesmo com o gestor parado) ou por um **novo login do mesmo utilizador** noutro IP (uma sessão por utilizador). Cinco passwords erradas num minuto bloqueiam o IP durante 60 s. Se a fw for recarregada, o gestor repõe as sessões ativas; as sessões ficam guardadas em disco e sobrevivem a um reinício do gestor.

```bash
make sessoes          # cadeia com controlo de acesso + portal no r2 + gestor (fica a correr)
make acesso           # teste: login, IP falsificado, logout, inatividade, duração, força bruta...
make cadeia AUT=1     # só a cadeia com a fw em modo sessões e o portal (sem o gestor)
```

Num cliente (terminal do nó no `make gui`), com o gestor a correr:

```bash
python3 /vagrant/acesso/cliente.py login -u web -p qosi-web
python3 /vagrant/acesso/cliente.py estado
python3 /vagrant/acesso/cliente.py logout
```

Utilizadores de demonstração (um por cliente): `voip`, `video`, `web`, `bulk1`, `bulk2`, `bulk3`, com a password `qosi-<nome>`. Para gerir (na VM): `sudo /opt/core/venv/bin/python acesso/sessoes.py utilizador adicionar|remover|listar NOME`.

Novos contadores da firewall: `portal` (tráfego para o portal), `sem_sessao` (clientes sem sessão ou com IP falsificado), `sessao_terminada` (respostas para quem perdeu a sessão). O conjunto `suspeitos` junta as origens bloqueadas acima de 100 pacotes/s, para o controlador (ataque A1).

## Controlador (configuração C3)

`controlador/controlador.py` corre no host da VM, fora do caminho dos pacotes, e fecha o ciclo **medir → decidir → atuar** a cada segundo. A C3 é a C2 mais o controlador e o controlo de acesso.

```
            sFlow (1 em 64)                      contadores (docker exec / ovs-ofctl)
 ovs-sn, sw-acesso ──────▶  coletor  ┐        ┌── policer, scheduler, fw (suspeitos), portas do sw-acesso
                                     ▼        ▼
                              politica.py (QoS com histerese, detetores de flood)
                                     │
        ┌────────────────────────────┼─────────────────────────────┬──────────────────────┐
        ▼                            ▼                             ▼                      ▼
 tc actions replace (policer)   tc class change (HTB)   OpenFlow drop no ovs-sn   meter no sw-acesso
        QoS dinâmico                                         (A1)                     (A2)
```

**QoS dinâmico** (`controlador/politica.py`), sempre a partir dos valores da C2 e sem reiniciar as VNFs (o policer tem índices fixos e muda-se com `tc actions replace`; o HTB com `tc class change`):

| Parâmetro | Sobe quando | Desce quando | Limites |
|---|---|---|---|
| Bulk por cliente (policer) | há folga (9,5 − EF − AF4 − BE, pelo pico dos últimos 10 s) e poucos clientes bulk ativos; +1 Mbit/s a cada 3 s | logo que as classes prioritárias pedem mais | 3 (contrato da C2) a 9,5 Mbit/s |
| EF (policer + tecto HTB) | o policer descarta VoIP 2 s seguidos (mais chamadas do que o contrato); +0,25. Tem prioridade sobre o AF4 acima do contrato: se não couber, o AF4 cede o necessário | o uso fica abaixo de metade durante 10 s | 1 a 2 Mbit/s |
| AF4 (policer + garantia HTB) | o vídeo usa pelo menos o contrato e tem mais de 5% remarcado AF42 durante 3 s (remarcação abaixo disso são rajadas); +0,5 | sem excesso e com pouco uso durante 10 s; ou cede ao EF | 5 a 7 Mbit/s |
| BE (garantia HTB) | volta a 2 quando há espaço | encolhe só para caber o EF/AF4 | ≥ 1 Mbit/s; EF+AF4+BE+LE ≤ 9 |

**Floods**, com dois detetores independentes (cada evento diz qual viu primeiro):

| Ataque | sFlow | Contadores exatos | Ação |
|---|---|---|---|
| A1: origem externa a inundar os clientes | > 5000 pacotes/s de uma origem que não é um dos servidores, 2 s seguidos, à entrada do ovs-sn | origem no conjunto `suspeitos` da fw (bloqueada a > 100 pacotes/s) | regra `drop` no ovs-sn para a origem, antes de qualquer VNF; `idle_timeout=10`: sai sozinha 10 s depois de o ataque parar |
| A2: cliente comprometido a inundar para fora | > 4 Mbit/s ou > 3000 pacotes/s vindos da porta do cliente **e quase sem resposta** (menos de 1 pacote de volta dos mesmos destinos por cada 10 enviados), 2 s seguidos | o mesmo pelos contadores da porta no sw-acesso (enviados vs entregues ao cliente) | **meter OpenFlow de 1 Mbit/s** na porta do cliente durante 30 s (`--a2 quarentena`: drop); depois volta a avaliar |

O controlador também corre o gestor de sessões do controlo de acesso (por isso não se corre `make sessoes` ao mesmo tempo); no A2, o evento diz que utilizador tinha sessão naquele IP.

```bash
make controlador                 # C3: cadeia + portal + controlador (fica a correr; Ctrl+C desliga)
make teste-controlador           # bulk, EF, A1, A1 lento, A2 e desligar, com tráfego real (~3 min)
make teste-controlador SO=a1,a2  # só alguns
make cenario CONFIG=C2,C3        # o cenário das 4 classes com e sem controlador
make unitarios                   # política e sFlow, sem rede
```

Na VM, opções: `sudo /opt/core/venv/bin/python controlador/controlador.py --a2 quarentena --sem-sessoes --registo /tmp/ctl.csv`.

Saídas: eventos em `/tmp/qosi/eventos.jsonl` (também no ecrã), estado atual em `/tmp/qosi/controlador.json` e métricas Prometheus em `http://<vm>:9102/metrics` (`/estado` dá o JSON). Na C3, cada execução do `make cenario` guarda também `controlador.csv` (parâmetros e taxas a cada segundo) e `eventos.jsonl`.

Ao desligar, o controlador apaga as regras e os meters que criou, desliga o sFlow e repõe os parâmetros da C2.

### Calibração dos limiares

Os limiares acima foram escolhidos a partir da capacidade do gargalo e dos contratos e acertados com medições (`make calibracao`). A primeira calibração mudou quatro coisas: um upload TCP legítimo enche a ligação ascendente tanto como o flood A2, por isso o A2 passou a exigir também que o tráfego quase não tenha resposta (o upload recebe ACKs, o flood não); o A1 por sFlow subiu de 2000 para 5000 pacotes/s (a origem legítima mais pesada, o VoIP a 1 pacote/ms, chegou a ~1350); o limiar da firewall desceu de 500 para 100 pacotes/s (acessos negados normais ficam abaixo de 10, o A1 lento a ~600); e o AF4 passou a subir só quando o vídeo usa pelo menos o contrato (o de 4 Mbit/s chegou a 0,89). O controlador corre em modo de observação (mede e deteta, mas não bloqueia, não limita e não mexe no QoS) e o tráfego passa por fases: o cenário normal, um upload grande de um cliente, acessos negados ocasionais e um varrimento de portas de um host externo, os floods A1, A1 lento, A2 (pacotes grandes e pequenos), VoIP dentro e acima do contrato e vídeo a 4 e a 6,5 Mbit/s.

Para cada limiar, `resultados/calibracao-<data>/resumo.txt` dá o máximo do tráfego normal, o nível do que deve apanhar (p10 e mediana) e as margens dos dois lados; `calibracao.png` mostra cada segundo medido com o limiar a tracejado.

```bash
make calibracao                  # todas as fases (~5 min)
make calibracao SO=normal,a1     # só algumas
```

## Experiências finais

`make experiencias` corre as experiências do relatório (E2 carga, E3 dinâmico, E4 A1, E4b acesso por sessões, E5 A2, E6 overhead, E7 equidade; a numeração está em `NUMERO`, em `testes/experiencias.py`), cada uma com 5 execuções de 60 s por configuração; o resumo dá a média e o intervalo de confiança a 95 % (t de Student) de cada métrica, e os gráficos vêm no fim.

| Nome | O que mede | Configurações |
|---|---|---|
| `carga` | atraso, jitter e perdas do VoIP, débito do vídeo e fila do gargalo com a carga oferecida a 50, 70, 90, 100, 110 e 120 % do gargalo (VoIP + 4 Mbit/s de vídeo + bulk UDP nas portas do bulk, marcado LE) | C0, C1, C2, C3 |
| `overhead` | atraso num sentido e CPU por VNF com a cadeia contornada no ovs-sn, com as VNFs só a reencaminhar e ligando as funções uma a uma, com 5 Mbit/s de fundo | modos |
| `dinamico` | QoS estático vs dinâmico com a carga a mudar: bulk sozinho, entra vídeo, VoIP acima do contrato; débitos, perdas e tempos de reação | C2, C3 |
| `acesso` | host externo a tentar ligar-se a um cliente, cliente sem sessão, logout a meio e novo login, com tráfego legítimo a correr | C2, C3 |
| `a1` | flood externo a um cliente (20–45 s): VoIP, vídeo e bulk antes e durante, CPU da firewall, tempo de mitigação | C0, C2, C3 |
| `a2` | cliente comprometido em flood para fora (20–45 s): VoIP ascendente, download de outro cliente, tempo de mitigação | C0, C2, C3 |
| `equidade` | equidade × débito do policer: três clientes bulk com 8, 2 e 1 fluxos TCP (0–30 s), depois só o de 8 fluxos; débito por cliente, índice de Jain, débito total com todos e sozinho | C0, C1, C2, C3 |

```bash
make experiencias                       # todas (~4 h; a carga é a mais longa)
make experiencias EXP=a1,a2 REP=5       # só algumas
make experiencias EXP=carga CARGAS=50,100,120 CONFIG_EXP=C0,C3
```

Resultados em `resultados/exp-<data>/<experiência>/` (`resumo.txt`, `resumo.csv`, `<experiência>.png` e os ficheiros de cada execução).

## Monitorização (painel Streamlit)

```bash
make painel        # no host ou na VM; abre em http://localhost:8501 (Ctrl+C desliga)
make painel-sim    # o mesmo painel com dados simulados, sem topologia
```

No host, o `make painel` entra na VM com um túnel SSH (`-L 8501:localhost:8501`), por isso basta abrir `http://localhost:8501` no browser. Na primeira vez cria um venv em `/opt/qosi-painel` com o Streamlit (`monitor/requisitos.txt`). Se o exportador ainda não estiver a correr, arranca-o em segundo plano (fica a correr; o `make limpar` pára-o).

De onde vem cada gráfico e como é calculado (o equivalente às queries do Grafana) está em [`docs/painel-metricas.md`](docs/painel-metricas.md). O painel não calcula nada à parte: só lê o que já existe e faz diferenças entre duas leituras dos mesmos contadores (a cada 2 s, por omissão).

| Fonte | O que dá ao painel |
|---|---|
| exportador `:9101/metrics` (`monitor/exportador.py`, formato Prometheus) | contadores da firewall, das regras do classifier e do policer, das classes do scheduler, do gargalo, das regras do ovs-sn (incluindo o drop do A1), dos meters do A2 e dos pacotes que entram e saem de cada VNF |
| controlador `:9102/estado` (`make controlador`) | parâmetros de QoS atuais e da C2, bloqueios A1, clientes limitados (A2), sessões |
| `/tmp/qosi/eventos.jsonl` | eventos do controlador (A1, A2, ajustes de QoS) e do gestor de sessões (logins, fins de sessão, logins falhados) |
| `resultados/*/resumo.csv` (`make cenario`) | medições das experiências: atraso, jitter e perdas do VoIP (irtt), tempo de resposta da web (curl), débitos, fila do gargalo |

Páginas:

- **Ao vivo**: a cadeia animada (servidores → ovs-sn → fw → cl → po → sc → gargalo → clientes), com os pacotes a fluir, coloridos pela classe a partir do classifier, e a cair a vermelho no nó que os descarta, com os pacotes/s e o motivo. Por baixo, os gráficos em tempo real: débito, descartes, perdas e atraso de fila por classe; descartes por nó; atraso de fila no gargalo; e os parâmetros do controlador com as suas ações (A1, A2, ajustes de QoS) marcadas no tempo.
- **Controlador e sessões**: parâmetros atuais vs C2 e a sua evolução, bloqueios A1, limites A2, sessões ativas e a lista de eventos, filtrável por tipo.
- **Resultados das experiências**: escolhe-se uma pasta de `resultados/` e compara-se cada configuração (C0–C3) nas métricas do `resumo.csv` (média das repetições).

O `make painel-sim` usa `monitor/simulador.py`, que serve as mesmas rotas noutras portas (9201/9202) com um guião de 120 s (tráfego normal, ajustes de QoS, A1, A2, sessões) e escreve eventos em `/tmp/qosi-sim`. Serve só para experimentar o painel sem a topologia: os dados não vêm da rede e o painel mostra um aviso enquanto os vê. Também corre fora da VM, com Python e Streamlit:

```bash
python3 monitor/simulador.py &
QOSI_RUN=/tmp/qosi-sim streamlit run monitor/painel.py
```

As contas do painel têm testes unitários em `testes/test_painel.py` (correm com o `make unitarios`).

## Estrutura

```
Vagrantfile               VM Ubuntu 24.04
provision/provision.sh    instala CORE, OVS, Docker, ferramentas e módulos do kernel
vnf/                      imagem das VNFs (qosi/vnf) e os scripts de cada função (vnf/bin)
topologias/               cadeia_minima.py (validação) e topologia.py (topologia completa)
testes/                   gerador de tráfego (trafego.py), testes E1 (e1.py), controlo de acesso (acesso.py),
                          controlador (controlador.py), calibração dos limiares (calibracao*.py), experiências finais
                          (experiencias*.py) e unitários (test_*.py, incluindo as contas do painel)
acesso/                   portal cativo, gestor de sessões, cliente e credenciais
controlador/              controlador C3: coletor sFlow, política, atuadores, OVS
monitor/                  exportador de métricas (Prometheus) e painel Streamlit (painel.py, fontes.py, simulador.py)
scripts/                  verificação do ambiente e utilitários
docs/                     notas: métricas do painel e queries PromQL equivalentes (painel-metricas.md)
```

## Testes

| Comando | O que testa |
|---|---|
| `make teste` | cadeia mínima: o tráfego atravessa a VNF e é remarcado |
| `make e1` | cada VNF da cadeia, isoladamente (testes E1) |
| `make acesso` | controlo de acesso: login, IP falsificado, logout, inatividade, duração, força bruta |
| `make teste-controlador` | controlador com tráfego real: bulk, EF, A1, A1 lento e A2 |
| `make unitarios` | política do controlador, sFlow e contas do painel, sem rede |
