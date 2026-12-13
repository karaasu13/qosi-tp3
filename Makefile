# Funciona dentro e fora da VM: no host, cada alvo é reencaminhado para a VM
# (vagrant ssh), por isso basta "make topologia" ou "make gui" na pasta do repo.
PY := sudo /opt/core/venv/bin/python
SESSAO := 10
TARGETS := ajuda verificar imagem teste manter topologia parar gui cenario baseline cadeia transparente e1 acesso sessoes controlador teste-controlador calibracao experiencias unitarios monitor limpar
CONFIG ?= C0
DURACAO ?= 30
REP ?= 1

ifneq ($(shell hostname),qosi-tp3)
# ---------------------------------------------------------------- no host
.PHONY: $(TARGETS) up painel painel-sim
.DEFAULT_GOAL := ajuda

up:
	vagrant up

# o painel corre na VM; o túnel SSH leva-o a http://localhost:8501 no host
painel painel-sim:
	@echo "painel em http://localhost:8501 (Ctrl+C desliga)"
	@vagrant ssh -c "cd /vagrant && make $@ $(MAKEOVERRIDES)" -- -L 8501:localhost:8501

$(TARGETS):
	@vagrant ssh -c "cd /vagrant && make $@ $(MAKEOVERRIDES)"

else
# ---------------------------------------------------------------- na VM
.PHONY: $(TARGETS) painel painel-sim painel-deps

ajuda:
	@echo "make verificar  - confirma ferramentas, serviços e funções do kernel"
	@echo "make imagem     - (re)constrói a imagem Docker das VNFs"
	@echo "make teste      - cadeia mínima no CORE (srv - OVS - VNF - cli) e desliga"
	@echo "make manter     - igual, mas deixa a sessão ligada para inspecionar"
	@echo "make topologia  - topologia completa no core-daemon (fica ligada)"
	@echo "make gui        - abre o core-gui já na sessão $(SESSAO) (cria-a se não existir)"
	@echo "make parar      - apaga a sessão da topologia"
	@echo "make cenario    - tráfego das 4 classes e medição (CONFIG=C0|C1|C2|C3 DURACAO=30 REP=1)"
	@echo "make baseline   - cenário em C0 e C1 seguidos, com tabela comparativa"
	@echo "make cadeia     - VNFs com as funções ligadas (firewall, classifier, policer, scheduler)"
	@echo "                  (AUT=1: firewall com sessões e portal cativo no r2)"
	@echo "make transparente - VNFs só a reencaminhar (como em C0/C1)"
	@echo "make e1         - teste funcional de cada VNF (VNF=fw,cl,po,sc)"
	@echo "make sessoes    - cadeia com controlo de acesso + gestor de sessões (fica a correr)"
	@echo "make acesso     - teste do controlo de acesso (login, sessões, expiração)"
	@echo "make controlador - C3: cadeia + controlo de acesso + controlador (fica a correr)"
	@echo "make teste-controlador - teste do controlador (QoS dinâmico, A1, A2) com tráfego"
	@echo "make calibracao - mede tráfego normal e ataques e confirma os limiares (~5 min; SO=fases)"
	@echo "make experiencias - experiências finais (EXP=carga,overhead,dinamico,acesso,a1,a2 REP=5 DURACAO=60)"
	@echo "make unitarios  - testes unitários da política do controlador e do sFlow"
	@echo "make monitor    - exportador de métricas em http://<vm>:9101/metrics"
	@echo "make painel     - painel Streamlit em http://localhost:8501 (arranca o exportador se preciso)"
	@echo "make painel-sim - o painel com dados simulados (não precisa da topologia)"
	@echo "make limpar     - remove sessões/contentores/bridges que tenham ficado"
	@echo "(no host: 'make up' cria/arranca a VM)"

verificar:
	sudo scripts/verificar_ambiente.sh

imagem:
	sudo docker build -q -t qosi/vnf:latest vnf

teste: imagem
	$(PY) topologias/cadeia_minima.py

manter: imagem
	$(PY) topologias/cadeia_minima.py --manter

topologia: imagem
	$(PY) topologias/topologia.py

parar:
	$(PY) topologias/topologia.py --parar

gui:
	@if [ -z "$$DISPLAY" ]; then echo "Sem DISPLAY: corre 'make gui' no host (ou entra com 'vagrant ssh -- -X')."; exit 1; fi
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	@command -v xterm >/dev/null || sudo apt-get install -y -q xterm
	@/opt/core/venv/bin/python scripts/gui_config.py
	core-gui -s $(SESSAO)

# a sessão existe e está completa (uma sessão que falhou a arrancar fica sem interfaces)
TOPOLOGIA_LIGADA = sudo /opt/core/venv/bin/python -c "import sys; sys.path.insert(0, 'topologias'); import topologia as t; from core.api.grpc import client; c=client.CoreGrpcClient(); c.connect(); exit(0 if t.sessao_completa(c) else 1)"

# argon2-cffi (hash das passwords) no Python do CORE: o provision.sh já o instala,
# isto cobre as VMs criadas antes
dependencias:
	@$(PY) -c 'import argon2' 2>/dev/null || sudo /opt/core/venv/bin/pip install -q argon2-cffi

cenario: dependencias
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) testes/trafego.py --config $(CONFIG) --duracao $(DURACAO) --repeticoes $(REP)

baseline:
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) testes/trafego.py --config C0,C1 --duracao $(DURACAO) --repeticoes $(REP)

VNF ?= fw,cl,po,sc

cadeia:
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) topologias/topologia.py --modo cadeia $(if $(filter 1,$(AUT)),--autenticacao)

transparente:
	$(PY) topologias/topologia.py --modo transparente

e1: imagem
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) testes/e1.py --vnf $(VNF)

sessoes: dependencias
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) topologias/topologia.py --modo cadeia --autenticacao
	$(PY) acesso/sessoes.py servir

acesso: imagem dependencias
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) testes/acesso.py

controlador: dependencias
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) topologias/topologia.py --modo cadeia --autenticacao
	$(PY) controlador/controlador.py $(ARGS)

teste-controlador: imagem dependencias
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) testes/controlador.py $(if $(SO),--so $(SO))

calibracao: imagem dependencias
	@dpkg -s python3-matplotlib >/dev/null 2>&1 || sudo apt-get install -y -q python3-matplotlib
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) testes/calibracao.py $(if $(SO),--so $(SO))

# EXP=carga,overhead,dinamico,acesso,a1,a2 (por omissão todas), REP=5, DURACAO=60
experiencias: REP = 5
experiencias: DURACAO = 60
experiencias: imagem dependencias
	@dpkg -s python3-matplotlib >/dev/null 2>&1 || sudo apt-get install -y -q python3-matplotlib
	@$(TOPOLOGIA_LIGADA) || $(MAKE) --no-print-directory topologia
	$(PY) testes/experiencias.py $(if $(EXP),--exp $(EXP)) --rep $(REP) --duracao $(DURACAO) $(if $(CARGAS),--cargas $(CARGAS)) $(if $(CONFIG_EXP),--config $(CONFIG_EXP))

unitarios:
	python3 -m unittest discover -s testes -p 'test_*.py' -v

monitor:
	$(PY) monitor/exportador.py

# ---------------------------------------------------------------- painel (Streamlit)
PAINEL_VENV := /opt/qosi-painel
STREAMLIT = $(PAINEL_VENV)/bin/streamlit run monitor/painel.py --server.address 0.0.0.0 \
	--server.port 8501 --server.headless true --browser.gatherUsageStats false

painel-deps:
	@test -x $(PAINEL_VENV)/bin/streamlit || { sudo python3 -m venv $(PAINEL_VENV) && \
		sudo $(PAINEL_VENV)/bin/pip install -q -r monitor/requisitos.txt; }

# o exportador fica a correr em segundo plano depois de o painel desligar (make limpar pára-o)
painel: painel-deps
	@curl -sf -o /dev/null --max-time 5 http://127.0.0.1:9101/metrics || { \
		echo "a arrancar o exportador (log em /tmp/qosi-exportador.log)"; \
		sudo -b sh -c '/opt/core/venv/bin/python monitor/exportador.py > /tmp/qosi-exportador.log 2>&1'; sleep 2; }
	$(STREAMLIT)

# simulador noutras portas (9201/9202), para não chocar com o exportador e o controlador verdadeiros
painel-sim: painel-deps
	@python3 monitor/simulador.py --porta-exportador 9201 --porta-controlador 9202 & SIM=$$!; \
	trap "kill $$SIM 2>/dev/null" EXIT INT TERM; sleep 1; \
	QOSI_RUN=/tmp/qosi-sim QOSI_EXPORTADOR=http://127.0.0.1:9201/metrics \
	QOSI_CONTROLADOR=http://127.0.0.1:9202/estado $(STREAMLIT)

limpar:
	-$(PY) topologias/topologia.py --parar
	-sudo pkill -f '[m]onitor/exportador.py'
	-sudo pkill -f '[a]cesso/portal.py'
	-sudo /opt/core/venv/bin/core-cleanup
	-sudo docker rm -f vnf1 fw cl po sc
	-for b in $$(sudo ovs-vsctl list-br | grep -E '^[bp]\.[0-9]+\.(a|5a)$$'); do sudo ovs-vsctl del-br $$b; done

endif
