// Corpo do relatório final. No Typst, relatorio.typ = preâmbulo do progresso.typ + este ficheiro.
// Pôr a true depois de carregar as 4 figuras (arquitetura.png, carga.png, calibracao_a2_norm.png, calibracao_a2_resposta.png) na raiz do projeto.
#let figuras = false
#let fig(caminho, ..args) = if figuras { image(caminho, ..args) } else {
  rect(width: 100%, height: 4cm, fill: luma(245), stroke: 0.5pt + luma(200))[
    #align(center + horizon)[#text(fill: luma(120))[figura em falta: #raw(caminho)]]
  ]
}

#let barra(v, maximo, cor) = box(width: 100% * calc.min(v / maximo, 1), height: 7pt, fill: cor, radius: (right: 2pt))
#let cores4 = (rgb("257de0"), rgb("f47230"), rgb("00b894"), rgb("f2a900"))
#let pt(v, d) = str(calc.round(v, digits: d)).replace(".", ",")

#align(center)[
  #text(size: 17pt, weight: "bold")[Relatório final] \
  #v(2pt)
  #text(size: 11.5pt, fill: luma(90))[TP3 — Monitorização e Controlo de QoS via VNFs]
]
#v(6pt)

= Introdução

Este relatório descreve a solução final do TP3 e os resultados da sua avaliação. Implementámos os cinco aspetos de QoS do enunciado (classificação, controlo de acesso, policiamento, agendamento e monitorização) como funções de rede virtualizadas (VNFs) em contentores Docker, num nó de serviço na borda de uma rede de acesso emulada no CORE. O Open vSwitch encadeia as VNFs com regras OpenFlow #cite(<openflow>), seguindo a arquitetura NFV da ETSI #cite(<etsi-nfv>) e o modelo de _service function chaining_ do RFC 7665 #cite(<rfc7665>).

A proposta previa ainda, como inovação, um controlador em ciclo fechado. Em relação ao relatório de progresso, a solução ganhou três peças: o *controlo de acesso por sessões*, com um portal cativo e passwords guardadas com Argon2id; o *controlador*, que ajusta o QoS a quente e mitiga dois tipos de flood; e um *painel em Streamlit*, que mostra a cadeia em tempo real. Os limiares do controlador foram calibrados com medições, e as sete experiências da proposta (E1–E7) correram todas: 200 execuções de 60 s, sem falhas, com intervalos de confiança de 95 %.

Todo o código, os scripts das experiências e as instruções estão no repositório público #link("https://github.com/karaasu13/qosi-tp3")[github.com/karaasu13/qosi-tp3]. Cada passo corre com um comando (`make topologia`, `make controlador`, `make experiencias`, `make painel`), dentro de uma VM criada com Vagrant.

= Arquitetura e ambiente

== Ambiente

Os três elementos do grupo usam a mesma VM Ubuntu 24.04, criada com Vagrant, com o CORE 9.2.1, o Open vSwitch 3.3 e o Docker. Os switches do CORE são bridges OVS. O tráfego é gerado e medido com `iperf3`, `irtt`, `curl`, `hping3` e Scapy. Como todos os nós partilham o relógio da VM, o atraso num só sentido medido pelo `irtt` é exato.

== Topologia e caminho dos pacotes

#figure(
  fig("arquitetura.png", width: 92%),
  caption: [Arquitetura da solução. O tráfego descendente atravessa as quatro VNFs no ovs-sn antes do gargalo; o controlador e o painel ficam fora do caminho dos pacotes.],
) <fig-arquitetura>

A topologia é a da proposta (@fig-arquitetura). Três servidores (VoIP, vídeo e web) e um host externo sem autorização (o "atacante") ligam-se a um router de núcleo (r1), que liga ao router de borda (r2). Entre o r2 e a ligação de acesso fica o nó de serviço, o switch ovs-sn, com as quatro VNFs. A ligação de acesso é o *gargalo*: 10 Mbit/s com uma fila FIFO de cerca de 150 ms, para que o _bufferbloat_ #cite(<bufferbloat>) seja visível na configuração de referência. Do outro lado, o switch de acesso (sw-acesso) liga seis clientes: VoIP, vídeo, web e três clientes de bulk.

No sentido descendente (servidores → clientes), o tráfego passa por fw → cl → po → sc → gargalo. No sentido ascendente passa apenas pelo Classifier e pela Firewall, porque não é o sentido congestionado. O ovs-sn não aprende endereços: as regras por porta de entrada obrigam cada pacote a atravessar as VNFs pela ordem certa, e são permanentes, por isso o encaminhamento continua se o controlador falhar.

Na integração encontrámos dois problemas do CORE. As duas interfaces de uma VNF transparente no mesmo switch formam um ciclo L2 enquanto as regras OpenFlow não estão instaladas (medimos mais de 500 mil broadcasts num segundo), por isso as regras passaram a ser instaladas antes de as VNFs reencaminharem. E o CORE liga cada interface ao switch por uma bridge intermédia que aprende MACs e, no arranque, aprendia alguns do lado errado; transformámos essas bridges em ligações ponto a ponto.

= Cadeia de VNFs

Cada VNF é um contentor com duas interfaces sem endereço IP, transparente em L2. A função está num script dentro da imagem, e os parâmetros podem mudar-se a quente: os token buckets do Policer têm índices fixos e mudam-se com `tc actions replace`, e as classes do HTB com `tc class change`, sem reiniciar a VNF. É por aí que atua o controlador.

#figure(
  table(
    columns: (auto, 1.2fr, 1.9fr),
    table.header[VNF][Implementação][Função e parâmetros (C2)],
    [*1 Firewall*], [bridge Linux + nftables (família `bridge`, conntrack); política drop],
      [Só aceita ligações iniciadas pelos clientes e as respostas. Na C3 só aceita clientes com sessão (@sec-acesso). Junta no conjunto `suspeitos` as origens bloqueadas acima de 100 pacotes/s.],
    [*2 Classifier*], [`tc flower` + `pedit` no campo DS #cite(<rfc2474>)],
      [Fronteira de confiança: apaga o DSCP dos hosts e marca pela origem, segundo o RFC 4594 #cite(<rfc4594>): VoIP → EF #cite(<rfc3246>), vídeo → AF41 #cite(<rfc2597>), web → BE, bulk → LE #cite(<rfc8622>).],
    [*3 Policer*], [`tc police` (token bucket #cite(<rfc2697>)) por classe e por cliente],
      [EF limitado a 1 Mbit/s, com o excesso descartado; vídeo acima de 5 Mbit/s remarcado AF42; bulk limitado a 3 Mbit/s por cliente.],
    [*4 Scheduler*], [HTB a 9,5 Mbit/s; folhas `pfifo` e `fq_codel` #cite(<rfc8290>)],
      [EF com prioridade estrita; AF4 com 5 Mbit/s garantidos, BE com 2 e LE com 0,5, todos com empréstimo. O shaping abaixo dos 10 Mbit/s tira a fila do gargalo e trá-la para aqui, onde cada classe tem a sua.],
  ),
  caption: [VNFs da cadeia, implementação e parâmetros da configuração estática (C2).],
) <tab-vnfs>

A cadeia difere da sugerida no enunciado: a Firewall vem primeiro, para que o tráfego não autorizado não gaste recursos nas outras funções; há um Scheduler, sem o qual a marcação não teria efeito; e o Monitor fica fora do caminho dos pacotes. Em relação à proposta, houve três ajustes técnicos, já descritos no relatório de progresso: a Firewall usa uma bridge, porque o `tc` corre antes do netfilter; o AF42 fica só como marca, porque o GRED com `dsmark` saiu do kernel na versão 6.3; e a rajada do policer do bulk subiu para 128 KB, porque com 30 KB o TCP não passava de 1,3 Mbit/s.

Os testes funcionais E1 (`make e1`) verificam cada VNF isolada: 17 verificações, todas a passar, já reportadas no relatório de progresso.

= Controlo de acesso por sessões <sec-acesso>

Na versão inicial, a Firewall só bloqueava um host externo. Com o controlo de acesso, o tráfego bloqueado pode ser também o de um cliente legítimo que ainda não iniciou sessão. Um cliente da rede de acesso só passa a Firewall depois de se autenticar num *portal cativo* em HTTPS, que corre no r2 (o gateway dos clientes):

- O portal descobre o IP do cliente pela própria ligação e o MAC pela tabela ARP do r2, e envia-os ao gestor de sessões. Assim, um cliente não consegue abrir sessão em nome de outro.
- O gestor confere a password, guardada com *Argon2id* #cite(<rfc9106>) (m = 19 MiB, t = 2, p = 1, sal aleatório), a configuração mínima recomendada pela OWASP #cite(<owasp>). Depois acrescenta o par *MAC . IP* ao conjunto `autorizados` do nftables da Firewall.
- Cada elemento do conjunto tem um tempo de inatividade de 120 s, renovado por cada pacote do cliente. É o próprio nftables que o apaga, por isso uma sessão inativa expira mesmo que o gestor esteja parado.
- Uma sessão termina por logout, por duração máxima (900 s, renovável), por inatividade ou por um novo login do mesmo utilizador noutro IP. Quando termina, também as ligações já abertas deixam de passar. Cinco passwords erradas num minuto bloqueiam o IP durante 60 s.

O teste `make acesso` cobre estes casos (login, IP falsificado, logout, inatividade, duração máxima, força bruta) e passa as 21 verificações.

= Controlador em ciclo fechado

O controlador corre no host da VM, fora do caminho dos pacotes, e fecha o ciclo *medir → decidir → atuar* a cada segundo. Mede por duas vias: o sFlow do ovs-sn e do sw-acesso (1 pacote em cada 64), recolhido por um coletor próprio, e os contadores exatos das VNFs e das portas do sw-acesso. A configuração *C3* é a C2 com o controlador e o controlo de acesso.

== QoS dinâmico

Na C2, os contratos são fixos. O controlador parte sempre desses valores e ajusta-os conforme a procura (@tab-qos). Para evitar oscilações, cada ajuste exige que a condição se mantenha durante alguns segundos, há uma margem entre o limiar de subida e o de descida e os passos são pequenos.

#figure(
  table(
    columns: (auto, 1.7fr, 1.3fr, auto),
    table.header[Parâmetro][Sobe quando][Desce quando][Limites],
    [Bulk por cliente], [há folga (9,5 − EF − AF4 − BE, pelo pico dos últimos 10 s) e poucos clientes bulk ativos; +1 Mbit/s a cada 3 s], [logo que as classes prioritárias pedem mais], [3 a 9,5 Mbit/s],
    [EF], [o policer descarta VoIP 2 s seguidos; +0,25 Mbit/s, com prioridade sobre o AF4 acima do contrato], [o uso fica abaixo de metade durante 10 s], [1 a 2 Mbit/s],
    [AF4], [o vídeo usa pelo menos o contrato e mais de 5 % é remarcado AF42 durante 3 s; +0,5 Mbit/s], [sem excesso e com pouco uso durante 10 s, ou para ceder ao EF], [5 a 7 Mbit/s],
    [BE], [volta a 2 Mbit/s quando há espaço], [só para caber o EF ou o AF4], [≥ 1 Mbit/s],
  ),
  caption: [Regras do QoS dinâmico. A soma das garantias EF + AF4 + BE + LE nunca passa de 9 Mbit/s.],
) <tab-qos>

== Mitigação de floods

Há dois ataques, e cada um tem dois detetores independentes, o sFlow como principal e os contadores exatos como verificação (@tab-floods). Cada evento regista qual dos dois detetou primeiro.

#figure(
  table(
    columns: (auto, 1.5fr, 1.2fr, 1.3fr),
    table.header[Ataque][sFlow][Contadores exatos][Ação],
    [*A1*: host externo inunda um cliente], [mais de 5000 pacotes/s de uma origem que não é um servidor, 2 s seguidos, à entrada do ovs-sn], [origem no conjunto `suspeitos` da Firewall], [regra `drop` no ovs-sn, antes de qualquer VNF; sai 10 s depois de o ataque parar],
    [*A2*: cliente comprometido inunda para fora], [mais de 4 Mbit/s ou 3000 pacotes/s vindos do cliente, *quase sem resposta* (menos de 1 pacote de volta por cada 10 enviados), 2 s seguidos], [o mesmo, pelos contadores da porta no sw-acesso], [meter OpenFlow de 1 Mbit/s na porta do cliente durante 30 s; depois volta a avaliar],
  ),
  caption: [Detetores e ações para os ataques A1 e A2.],
) <tab-floods>

No A2, o cliente não é bloqueado, mas limitado a 1 Mbit/s: pode ser um utilizador legítimo com a máquina comprometida, e assim mantém o acesso. A quarentena (drop) fica disponível como opção. O evento indica ainda que utilizador tinha sessão naquele IP. Ao desligar, o controlador apaga as regras e os meters que criou e repõe os parâmetros da C2.

== Calibração dos limiares <sec-calibracao>

A proposta não fixava valores para os limiares. Escolhemo-los a partir da capacidade do gargalo e dos contratos e confirmámo-los com medições (`make calibracao`). Nesta calibração, o controlador corre em modo de observação (mede e deteta, mas não atua) e o tráfego passa por várias fases: o cenário normal, um upload grande de um cliente, acessos negados ocasionais e um varrimento de portas, os floods A1, A1 lento e A2, VoIP dentro e acima do contrato e vídeo a 4 e a 6,5 Mbit/s. Para cada limiar comparamos o máximo do tráfego normal com o percentil 10 do tráfego que deve ser apanhado (@tab-calibracao).

#figure(
  table(
    columns: (1.5fr, auto, 1fr, 1fr, auto),
    align: (left, right, right, right, right),
    table.header[Limiar][Valor][Normal (máx.)][Alvo (p10)][Margens],
    [A1 por sFlow (pacotes/s de uma origem)], [5000], [1088], [130 485], [4,6 / 26],
    [Firewall: bloqueados por origem (pacotes/s)], [100], [6], [582], [16,7 / 5,8],
    [A2: resposta (recebidos / enviados)], [0,1], [0,46 (mín.)], [0,001 (p90)], [4,6 / 100],
    [A2 por sFlow (regra completa)], [1], [0,11], [1,91], [9,4 / 1,9],
    [AF4: uso do vídeo / contrato], [1], [0,90], [1,33], [1,1 / 1,3],
    [EF: descartes no policer (pacotes/s)], [0], [0], [71], [—],
  ),
  caption: [Resultado da calibração. Uma margem acima de 1 dos dois lados significa que o limiar separa o normal do ataque.],
) <tab-calibracao>

A primeira corrida mudou quatro valores. O A1 por sFlow subiu de 2000 para 5000 pacotes/s, porque a origem legítima mais pesada, o VoIP acima do contrato, chegou a cerca de 1100. O limiar da Firewall desceu de 500 para 100 pacotes/s, porque o A1 lento ficava abaixo de 500. O AF4 passou a subir só quando o vídeo usa todo o contrato. E, sobretudo, o débito não chega para detetar o A2: um upload TCP legítimo enche a ligação ascendente tanto como o flood (@fig-calibracao, à esquerda). O que os distingue é a resposta: o upload recebe ACKs, o flood quase não recebe nada (@fig-calibracao, à direita). Por isso o A2 exige as duas condições.

#figure(
  grid(
    columns: (1fr, 1fr),
    column-gutter: 8pt,
    fig("calibracao_a2_norm.png", width: 100%),
    fig("calibracao_a2_resposta.png", width: 100%),
  ),
  caption: [Calibração do A2. À esquerda, o débito normalizado não separa um upload legítimo do flood; à direita, a razão entre pacotes recebidos e enviados separa-os com margem (limiar 0,1). Cada ponto é um segundo medido.],
) <fig-calibracao>

= Monitorização

A monitorização tem três camadas, todas fora do caminho dos pacotes:

- Um *exportador* (`monitor/exportador.py`) lê, a cada pedido, os contadores do nftables, do `tc` (filtros do Classifier e do Policer, classes do Scheduler, fila do gargalo), das interfaces de cada VNF, das regras do ovs-sn e dos meters do sw-acesso, e publica-os no formato do Prometheus.
- O *controlador* publica o seu estado: parâmetros de QoS atuais, bloqueios A1, clientes limitados (A2) e sessões, além de um registo de eventos.
- Um *painel em Streamlit* (`make painel`) junta tudo. A página principal mostra a cadeia animada, com os pacotes a fluir de nó em nó, coloridos pela classe, e a cair a vermelho no nó que os descarta. Por baixo ficam os gráficos em tempo real (débito, descartes, perdas e atraso de fila por classe, descartes por nó, fila do gargalo e parâmetros do controlador com as suas ações). Há ainda uma página de sessões e eventos e outra com os resultados das experiências.

A proposta previa o Grafana. Optámos por concentrar a visualização no Streamlit, porque permite, numa só ferramenta, a cadeia animada e os resultados das experiências. Os gráficos calculam as taxas como diferenças entre duas leituras do mesmo contador, tal como o `rate()` do Prometheus. Como o exportador segue o formato do Prometheus, o mesmo painel podia ser montado no Grafana sem mudar nada. O documento `docs/painel-metricas.md` do repositório dá, para cada gráfico, a métrica, o cálculo e a query PromQL equivalente.

= Metodologia de avaliação

Comparamos quatro configurações: *C0*, sem QoS, com a FIFO longa no gargalo; *C1*, com AQM (`fq_codel` #cite(<rfc8290>)) no gargalo; *C2*, com a cadeia e parâmetros estáticos; e *C3*, com a cadeia, o controlo de acesso e o controlador. O tráfego tem quatro classes: VoIP (`irtt`, um pacote de 172 B a cada 20 ms, como numa chamada G.711), vídeo (`iperf3` TCP a 4 Mbit/s), web (pedidos `curl` de 100 KB) e bulk (`iperf3` TCP ou UDP, consoante a experiência).

Cada condição foi repetida *5 vezes, durante 60 s*, e os resultados são médias com intervalo de confiança de 95 % (t de Student, n = 5). Tudo é automático: `make experiencias` corre as experiências, guarda os ficheiros de cada execução e gera os resumos e os gráficos. A corrida final teve 200 execuções, sem erros. Nas tabelas seguintes, o IC é indicado quando não é desprezável face à média.

= Resultados

== E2 — Atraso e jitter em função da carga

A carga oferecida vai de 50 % a 120 % da capacidade do gargalo: VoIP, 4 Mbit/s de vídeo e bulk UDP marcado como LE, cujo débito controla a carga (@fig-carga e @tab-e2).

#figure(
  fig("carga.png", width: 100%),
  caption: [E2: métricas por configuração em função da carga oferecida (média e IC 95 %). A linha a tracejado marca 100 % da capacidade do gargalo; os eixos do atraso e da fila são logarítmicos.],
) <fig-carga>

#figure(
  table(
    columns: (1.5fr, auto, 1fr, 1fr, 1fr, 1fr, 1fr, 1fr),
    align: (left, left, right, right, right, right, right, right),
    table.header[Métrica][Conf.][50 %][70 %][90 %][100 %][110 %][120 %],
    table.cell(rowspan: 4)[VoIP p95 (ms)], [C0], [23,8], [28,1], [41 ± 11], [148], [148], [148],
    [C1], [1,52], [1,94], [2,45], [3,19], [3,56], [1,55],
    [C2], [0,59], [0,66], [0,82], [0,58], [0,65], [0,70],
    [C3], [1,20], [1,22], [1,32], [1,27], [1,22], [1,19],
    table.cell(rowspan: 2)[Vídeo (Mbit/s)], [C0 / C1], [4,0], [4,0], [4,0], [3,67 / 3,65], [2,68 / 2,66], [1,70 / 2,37],
    [C2 / C3], [4,0], [4,0], [4,0], [4,0], [4,0], [4,0],
    table.cell(rowspan: 2)[Perdas do bulk (%)], [C0 / C1], [0], [0], [0], [0,18 / 0], [0,23 / 0], [0,28 / 8,5],
    [C2 / C3], [0], [0], [2,1], [13,7], [25,7], [34,8],
    table.cell(rowspan: 3)[Fila no caminho (ms)], [C0], [3,3], [5,3], [12,4], [123], [124], [128],
    [C1], [3,7], [5,9], [6,9], [5,2], [5,2], [11],
    [C2 / C3], [6,9], [7,9], [15–17], [34], [44–45], [57],
  ),
  caption: [E2: principais métricas em função da carga oferecida (média de 5 execuções de 60 s).],
) <tab-e2>

- *C0* mostra o _bufferbloat_: a partir de 100 % de carga a FIFO enche e o VoIP espera cerca de 148 ms em cada pacote, no limite dos 150 ms recomendados para voz pela ITU-T G.114 #cite(<g114>). O vídeo, que é TCP, perde débito para o bulk UDP (1,7 Mbit/s a 120 %).
- *C1* mantém o atraso baixo (p95 abaixo de 4 ms), mas trata todos os fluxos por igual: o vídeo cai também para 2,4–3,7 Mbit/s acima de 100 %.
- *C2 e C3* protegem as classes em todas as cargas: o VoIP fica abaixo de 1,4 ms (p95), sem perdas, e o vídeo recebe sempre os 4 Mbit/s. A fila no caminho cresce com a carga, mas fica no Scheduler e é toda do bulk LE, que recebe apenas o que sobra (cerca de 5,1 Mbit/s) e absorve as perdas: 35 % a 120 % de carga. É o comportamento pretendido para uma classe de _lower effort_.
- O VoIP em C3 tem um p95 cerca de 0,6 ms acima do de C2. A diferença é constante e não depende da carga, por isso não vem de uma decisão de QoS; provavelmente deve-se ao trabalho do controlador na mesma VM, que lê os contadores de todas as VNFs a cada segundo e compete pela CPU com o reencaminhamento.

== E3 — QoS estático e dinâmico

O bulk corre sozinho dos 0 aos 20 s; o vídeo entra aos 20 s; e dos 35 aos 50 s um segundo fluxo VoIP (um pacote por ms) põe a classe EF acima do contrato de 1 Mbit/s (@tab-e3).

#figure(
  table(
    columns: (2fr, 1fr, 1fr),
    align: (left, right, right),
    table.header[Métrica][C2 (estático)][C3 (dinâmico)],
    [Bulk sozinho (Mbit/s)], [2,92], [*7,35*],
    [Bulk com o vídeo (Mbit/s)], [2,83], [*3,76*],
    [Vídeo (Mbit/s)], [4,01], [4,01],
    [VoIP: atraso p95 (ms)], [50,7], [*41,0*],
    [VoIP: perdas (%)], [9,2 ± 3,6], [*3,5 ± 1,0*],
    [Perdas do excesso EF (%)], [18,7 ± 7,7], [*2,65 ± 0,79*],
    [Alterações de QoS / reação do bulk / reação do EF], [—], [11 / 1,27 s / 2,96 s],
  ),
  caption: [E3: comportamento estático e dinâmico perante variações da carga.],
) <tab-e3>

Com o contrato fixo, o bulk sozinho fica nos 3 Mbit/s por cliente e desperdiça mais de metade da ligação. O controlador sobe o limite e o bulk chega a 7,35 Mbit/s; quando o vídeo entra, devolve a capacidade em 1,3 s, e o vídeo recebe os 4 Mbit/s nas duas configurações. Quando a procura EF passa o contrato, a C2 descarta 18,7 % do excesso; a C3 deteta os descartes ao fim de cerca de 3 s, sobe o EF em passos de 0,25 Mbit/s e as perdas descem para 2,65 %, concentradas no tempo de reação. O atraso do VoIP fica alto nas duas configurações durante esta fase (41–51 ms no p95). Provavelmente deve-se à fila da classe EF no Scheduler, que enche enquanto a procura está acima do teto da classe: na C2 isso dura toda a fase, e na C3 dura até o controlador subir o EF, em passos de 0,25 Mbit/s. Por isso o atraso é menor na C3.

== E4 — Ataque A1: flood externo

O atacante faz um flood (`hping3 --flood`) a um cliente dos 20 aos 45 s, com o cenário de quatro classes a correr (@tab-e4).

#figure(
  table(
    columns: (2fr, 1fr, 1fr, 1fr),
    align: (left, right, right, right),
    table.header[Métrica][C0][C2][C3],
    [VoIP p95 antes / durante o ataque (ms)], [149 / 149], [0,22 / 0,28], [0,45 / 0,73],
    [VoIP: perdas durante o ataque (%)], [1,13 ± 0,51], [0], [0],
    [Vídeo durante o ataque (Mbit/s)], [0,61], [4,00], [3,98],
    [Bulk durante o ataque (Mbit/s)], [1,61], [2,88], [4,20],
    [Pacotes bloqueados na Firewall], [0], [1,34 M], [37,7 k],
    [softirq da VM durante o ataque (%)], [90,5], [73,3], [68,3],
    [Tempo até à mitigação (s)], [—], [—], [*0,97 ± 0,07*],
  ),
  caption: [E4: impacto do flood externo e mitigação.],
) <tab-e4>

Sem proteção (C0), o flood chega ao gargalo, o vídeo cai para 0,6 Mbit/s e o VoIP passa a ter perdas. Na C2, a Firewall descarta o flood (1,34 milhões de pacotes) e as classes ficam protegidas, mas cada pacote do ataque continua a atravessar o ovs-sn e a entrar na Firewall. Na C3, o controlador deteta o ataque em menos de 1 s e instala um `drop` no ovs-sn, antes de qualquer VNF: a Firewall vê 35 vezes menos pacotes e o softirq da VM baixa. O VoIP fica abaixo de 1 ms em C2 e C3. A CPU da Firewall é maior na C3 (2,2 % contra 0,03 %); provavelmente deve-se ao controlador, que a cada segundo corre um processo dentro do contentor para ler o conjunto `suspeitos`, e esse processo conta para o cgroup da Firewall.

== E4b — Controlo de acesso por sessões

Com o tráfego legítimo a correr, o atacante tenta ligar-se a um cliente, um cliente sem sessão faz pedidos web, o cliente web faz logout aos 30 s e o cliente sem sessão faz login aos 45 s (@tab-e4b).

#figure(
  table(
    columns: (2fr, 1fr, 1fr),
    align: (left, right, right),
    table.header[Métrica][C2][C3],
    [Atacante: pedidos HTTP / pings com resposta], [0 de 40 / 0], [0 de 40 / 0],
    [Pedidos de um cliente sem sessão aceites], [100 %], [*0 %*],
    [Acesso cortado depois do logout], [—], [4,2 ± 1,3 s],
    [Login / acesso retomado depois do login], [—], [0,67 s / 1,84 s],
    [VoIP p95 (ms) / vídeo (Mbit/s)], [0,30 / 4,01], [0,56 / 4,01],
  ),
  caption: [E4b: acesso não autorizado com e sem sessões.],
) <tab-e4b>

As duas configurações bloqueiam o host externo. Só a C3 distingue um cliente da rede de acesso com e sem sessão: na C2, qualquer cliente passa. O login demora 0,67 s (incluindo a verificação Argon2id) e o tráfego legítimo das outras classes não é afetado.

== E5 — Ataque A2: cliente comprometido

Um cliente inunda para fora dos 20 aos 45 s. Como o sentido ascendente não passa pelo Policer nem pelo Scheduler, o flood enche a fila do gargalo nesse sentido (@tab-e5).

#figure(
  table(
    columns: (2fr, 1fr, 1fr, 1fr),
    align: (left, right, right, right),
    table.header[Métrica][C0][C2][C3],
    [VoIP ascendente p95 antes do ataque (ms)], [0,67], [1,15], [0,85],
    [VoIP ascendente p95 durante o ataque (ms)], [93,1], [92,4], [*1,93*],
    [Download de outro cliente durante o ataque (Mbit/s)], [9,44], [2,90], [7,42],
    [Tempo até à mitigação (s)], [—], [—], [*2,03 ± 0,03*],
  ),
  caption: [E5: impacto de um cliente comprometido e mitigação com o meter de 1 Mbit/s.],
) <tab-e5>

A cadeia estática não ajuda contra este ataque: na C2, o VoIP ascendente espera 92 ms, tal como na C0. Na C3, o controlador deteta o flood em 2 s (os 2 s seguidos que a regra exige) e limita o cliente a 1 Mbit/s com um meter OpenFlow; o VoIP volta a 1,9 ms. O download de outro cliente não é afetado (o valor da C2 é o limite de 3 Mbit/s por cliente do bulk; na C3 o controlador sobe esse limite).

== E6 — Overhead por VNF

Com 5 Mbit/s de fundo e sem congestão, medimos o atraso num sentido com a cadeia contornada no ovs-sn, com as VNFs só a reencaminhar e ligando as funções uma a uma (@tab-e6).

#figure(
  table(
    columns: (1.6fr, 1fr, 1fr, 1fr, 1fr, 1fr, 1fr),
    align: (left, right, right, right, right, right, right),
    table.header[Métrica][Contornada][Transp.][fw][fw+cl][+po][+sc],
    [Atraso p50 (ms)], [0,122], [0,139], [0,120], [0,109], [0,116], [0,157],
    [Atraso p95 (ms)], [0,207], [0,220], [0,217], [0,211], [0,211], [0,229],
    [IC 95 % do p50 (± ms)], [0,032], [0,044], [0,038], [0,029], [0,011], [0,044],
  ),
  caption: [E6: atraso num sentido do VoIP com cada função ligada. Não houve perdas em nenhuma variante.],
) <tab-e6>

O overhead da cadeia está abaixo da resolução da medição: as diferenças entre variantes (no máximo 0,035 ms no p50 e 0,022 ms no p95) ficam dentro dos intervalos de confiança. A CPU de cada VNF, medida pelo cgroup do contentor, fica entre 0,015 e 0,02 %, porque o reencaminhamento corre no kernel (bridge, `tc` e nftables), e não no espaço do utilizador. O softirq da VM ficou entre 1,1 e 3,1 %, com um IC largo. Com o Policer ligado, o fundo desce de 5 para 2,94 Mbit/s, porque passa a ter o limite de 3 Mbit/s do bulk.

== E7 — Equidade e débito

Três clientes bulk com 8, 2 e 1 fluxos TCP correm em simultâneo durante 30 s; depois fica apenas o cliente de 8 fluxos (@fig-e7).

#figure(
  {
    set text(size: 8.5pt)
    let linha(rotulo, valores, maximo, fmt) = (
      rotulo,
      ..valores.enumerate().map(((i, v)) => grid(
        columns: (1fr, 2.6em), column-gutter: 4pt, align: horizon,
        barra(v, maximo, cores4.at(i)), align(right, fmt(v)),
      )),
    )
    table(
      columns: (1.6fr, 1fr, 1fr, 1fr, 1fr),
      stroke: none,
      inset: (x: 4pt, y: 4pt),
      fill: none,
      align: horizon,
      table.header([], [C0], [C1], [C2], [C3]),
      ..linha([Cliente com 8 fluxos (Mbit/s)], (7.05, 6.78, 2.95, 2.88), 9.5, v => pt(v, 2)),
      ..linha([Cliente com 2 fluxos (Mbit/s)], (1.56, 1.70, 2.84, 2.84), 9.5, v => pt(v, 2)),
      ..linha([Cliente com 1 fluxo (Mbit/s)], (0.89, 0.86, 2.82, 2.81), 9.5, v => pt(v, 2)),
      ..linha([Índice de Jain], (0.569, 0.586, 1.0, 1.0), 1, v => pt(v, 2)),
      ..linha([Total, os três ativos (Mbit/s)], (9.50, 9.34, 8.62, 8.53), 9.5, v => pt(v, 2)),
      ..linha([Total, só o de 8 fluxos (Mbit/s)], (9.50, 9.41, 2.90, 6.29), 9.5, v => pt(v, 2)),
      ..linha([VoIP p95 (ms)], (150, 2.12, 0.77, 0.75), 150, v => if v >= 10 { pt(v, 0) } else { pt(v, 2) }),
    )
  },
  kind: image,
  caption: [E7: equidade entre clientes contra débito total (escala linear, por linha). O índice de Jain é $(sum x_i)^2 \/ (n sum x_i^2)$ #cite(<jain>).],
) <fig-e7>

Em C0 e C1, a ligação é dividida por fluxo, e não por cliente: o cliente com 8 fluxos fica com 7 Mbit/s e o de 1 fluxo com menos de 0,9 (Jain 0,57–0,59). O `fq_codel` não muda isto, porque é justo entre fluxos. Com o limite por cliente (C2 e C3), os três recebem cerca de 2,8 Mbit/s e o índice de Jain é 1. A contrapartida está no débito total: na C2, quando fica só um cliente, o limite fixo deixa-o em 2,9 Mbit/s e desperdiça 70 % da ligação. O controlador da C3 recupera parte dessa capacidade (6,3 Mbit/s) sem perder a equidade quando os três estão ativos. Nesta experiência, o VoIP em C3 ficou ao nível de C2 (0,75 ms).

= Discussão e limitações

Os resultados confirmam a motivação da proposta. A FIFO longa (C0) tem _bufferbloat_ e não protege nenhuma classe; o AQM (C1) resolve a latência, mas reparte a ligação por fluxo; a cadeia (C2) dá a cada classe o tratamento da sua marcação, com um overhead que não conseguimos medir. O controlador (C3) acrescenta o que uma configuração estática não consegue: usa a capacidade que os contratos fixos desperdiçam (E3, E7), reage a picos de VoIP acima do contrato (E3) e mitiga floods em 1 a 2 s, incluindo o A2, contra o qual a cadeia estática não faz nada (E5).

Há limitações que importa referir:

- *Emulação numa só VM.* Todos os nós partilham a CPU da VM. Isso dá relógios sincronizados, mas o controlador e os floods competem com a rede pelo mesmo processador: o softirq chega a 90 % durante o A1, e é provavelmente por isso que o VoIP em C3 tem cerca de 0,6 ms a mais no E2. Numa rede real, o controlador correria noutra máquina.
- *O bulk absorve toda a congestão.* Acima de 90 % de carga, as perdas do LE sobem até 35 %. É o objetivo de uma classe LE, mas um bulk UDP sem controlo de congestão, como o do E2, continua a gastar capacidade antes do Scheduler.
- *AF42 sem precedência de descarte.* Sem o `dsmark`, o excesso de vídeo é remarcado e contado, mas partilha a fila do AF41. O controlador usa a fração de AF42 como sinal para subir o AF4.
- *Limiares calibrados neste cenário.* Os limiares foram confirmados com o tráfego desta topologia (10 Mbit/s, seis clientes). Noutra rede, teriam de ser recalibrados, o que o `make calibracao` permite fazer.
- *Tempo de reação.* O controlador exige 2 a 3 s de evidência antes de agir, para evitar falsos positivos. No E3, as perdas residuais do EF concentram-se neste intervalo.

= Conclusão

Implementámos e avaliámos uma cadeia de quatro VNFs (Firewall com controlo de acesso por sessões, Classifier, Policer e Scheduler), encadeadas por OpenFlow no CORE, com um controlador em ciclo fechado e um painel de monitorização em tempo real. A cadeia mantém o VoIP abaixo de 1,4 ms (p95) e o vídeo nos 4 Mbit/s pedidos mesmo com 120 % de carga, quando sem QoS o VoIP chega a 148 ms. O controlador usa a capacidade que os contratos fixos desperdiçam (o bulk sozinho passa de 2,9 para 7,4 Mbit/s), reduz as perdas do VoIP acima do contrato de 18,7 % para 2,7 % e mitiga um flood externo em 0,97 s e um cliente comprometido em 2,0 s. Os limiares foram escolhidos com base nos contratos e confirmados com medições, com margem dos dois lados.

Como trabalho futuro, o controlador podia correr fora da VM, ligado aos switches como controlador OpenFlow remoto, e o sentido ascendente podia ter também policiamento por cliente, o que protegeria o VoIP ascendente mesmo antes de o A2 ser detetado.
