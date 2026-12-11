#!/usr/bin/env python3
"""
Controlador do TP3 (configuração C3): fora do caminho dos pacotes, corre no host
da VM e fecha o ciclo medir -> decidir -> atuar a cada segundo.

  Medir   contadores das VNFs (policer, scheduler, conjunto "suspeitos" da fw),
          estatísticas das portas do sw-acesso e amostras sFlow do ovs-sn e do
          sw-acesso (coletor próprio, UDP 6343).
  Decidir politica.py: QoS dinâmico com histerese e detetores de flood.
  Atuar   - QoS: muda débitos do policer e do scheduler a quente (atuadores.py);
          - A1, flood externo: regra OpenFlow drop no ovs-sn para a origem, antes
            de qualquer VNF, com idle_timeout (sai sozinha 10 s depois de o ataque parar);
          - A2, cliente comprometido: meter OpenFlow de 1 Mbit/s no sw-acesso para a
            porta do cliente, durante 30 s (ou quarentena: drop), e volta a avaliar;
          - sessões: corre o gestor de sessões do controlo de acesso (acesso/sessoes.py).

Deteção de floods com dois detetores independentes, como na proposta:
  sFlow       estimativa por amostragem (1 em 64) dos pacotes/s de cada origem;
  contadores  exatos: o conjunto "suspeitos" da fw (A1) e os contadores das portas
              do sw-acesso (A2).
Cada evento diz qual dos dois detetou primeiro (para a experiência dos tempos de deteção).

Estado em /tmp/qosi/controlador.json, eventos em /tmp/qosi/eventos.jsonl e
métricas Prometheus em http://<vm>:9102/metrics.

    sudo /opt/core/venv/bin/python controlador/controlador.py
    sudo /opt/core/venv/bin/python controlador/controlador.py --a2 quarentena --sem-sessoes
"""

import os

os.environ.setdefault("GRPC_VERBOSITY", "ERROR")  # sem avisos GOAWAY/ping_timeout do gRPC

import argparse
import csv
import ipaddress
import json
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
for _d in ("topologias", "acesso", "controlador"):
    sys.path.insert(0, str(RAIZ / _d))

import contadores as cnt  # noqa: E402
import eventos  # noqa: E402
import sessoes  # noqa: E402
import topologia as topo  # noqa: E402
from atuadores import AtuadorVNFs  # noqa: E402
from ovs import COOKIE_A1, COOKIE_A2, Bridge, ifindex  # noqa: E402
from politica import DetetorLimiar, Medida, Parametros, PoliticaQoS  # noqa: E402
from sflow import ColetorSFlow  # noqa: E402

ESTADO = eventos.DIR_RUN / "controlador.json"
REDE_CLIENTES = ipaddress.ip_network("10.0.0.0/24")


def quem_primeiro(dets: dict) -> str:
    """Detetor(es) que viram o ataque primeiro ("sflow", "contadores e sflow"...)."""
    if not dets:
        return "?"
    t = min(dets.values())
    return " e ".join(sorted(k for k, v in dets.items() if v - t < 0.5))


def ex_docker(vnf: str, c: str) -> tuple:
    r = subprocess.run(["docker", "exec", vnf, "sh", "-c", c], text=True, capture_output=True,
                       timeout=10)
    return r.returncode, r.stdout if r.returncode == 0 else r.stderr


@dataclass
class Opcoes:
    periodo: float = 1.0
    qos: bool = True
    floods: bool = True
    sessoes: bool = True
    amostragem: int = 64            # sFlow: 1 em cada N pacotes
    porta_sflow: int = 6343
    a1_pps: float = 5000            # sFlow: pacotes/s de uma origem externa para ser flood
    a1_idle: int = 10               # s sem pacotes até o bloqueio sair
    a2_mbps: float = 4.0            # débito ascendente de um cliente para ser flood
    a2_pps: float = 3000            # ou pacotes/s (floods de pacotes pequenos)
    a2_resposta: float = 0.1        # ... e recebe menos de 1 pacote por cada 10 que envia
    a2_modo: str = "limitar"        # limitar (meter) | quarentena (drop)
    a2_kbps: int = 1000
    a2_duracao: int = 30
    sessoes_duracao: int = 900
    sessoes_inatividade: int = 120
    porta_metricas: int = 9102
    registo: Path = None            # CSV com os parâmetros e as taxas a cada segundo
    base: Parametros = field(default_factory=Parametros)
    # calibração (testes/calibracao.py): atuar=False mede e deteta mas não muda nada
    # (sem regras, meters nem alterações ao QoS); observador recebe a cada passo o
    # que foi medido (dict), para comparar o tráfego normal com os ataques
    atuar: bool = True
    observador: object = None


class Controlador:
    def __init__(self, op: Opcoes = None, ex=ex_docker):
        self.op = op or Opcoes()
        self.ex = ex
        self.sn = Bridge(topo.bridge("ovs-sn"))
        self.ac = Bridge(topo.bridge("sw-acesso"))
        self.dev_r2 = topo.porta("ovs-sn", topo.PORTA["r2"])
        self.dev_cli = {cli: topo.porta("sw-acesso", k) for k, cli in enumerate(topo.CLIENTES, start=1)}
        self.dev_up = topo.porta("sw-acesso", 0)     # sw-acesso -> ovs-sn (o tráfego para os clientes entra aqui)
        self.ip_cli = {cli: f"10.0.0.{h}" for cli, h in topo.CLIENTES.items()}
        self.servidores = {f"{r}.{h}" for n, (r, h, _) in topo.SERVIDORES.items() if n != "atacante"}
        self.politica = PoliticaQoS(self.op.base)
        self.atuador = AtuadorVNFs(ex)
        self.det_a1 = DetetorLimiar(self.op.a1_pps, janelas=2)
        self.det_a2_cont = DetetorLimiar(1.0, janelas=2)     # valores normalizados (1 = limiar)
        self.det_a2_sflow = DetetorLimiar(1.0, janelas=2)
        self.coletor = ColetorSFlow(porta=self.op.porta_sflow)
        self.gestor = None
        self.bloqueios = {}          # ip -> info (A1)
        self.limitados = {}          # cliente -> info (A2)
        self.primeiro = {}           # (ataque, chave) -> {detetor: instante} (tempos de deteção)
        self.contagem = {"alteracoes": 0, "A1": 0, "A2": 0}
        self.anterior = None
        self.portas_ant = None
        self.fw_ant = None
        self.obs = {}
        self.estado = {}
        self.qos_ativo = False
        self._parar = threading.Event()
        self._fim = []

    # ================================================================ arranque
    def arrancar(self) -> "Controlador":
        op = self.op
        for br in (self.sn, self.ac):
            if subprocess.run(["ovs-vsctl", "br-exists", br.nome]).returncode:
                raise RuntimeError(f"bridge {br.nome} não existe: a topologia está ligada? (make topologia)")
        self.if_r2 = ifindex(self.dev_r2)
        self.of_r2 = self.sn.ofport(self.dev_r2)
        self.if_cli = {ifindex(d): cli for cli, d in self.dev_cli.items()}
        self.if_up = ifindex(self.dev_up)
        self.of_cli = {cli: self.ac.ofport(d) for cli, d in self.dev_cli.items()}
        self.cli_of = {v: k for k, v in self.of_cli.items()}
        # restos de uma execução anterior que não terminou bem
        self.sn.apagar_regras(f"cookie={COOKIE_A1:#x}/-1")
        self.ac.ativar_of13()
        self.ac.apagar_regras(f"cookie={COOKIE_A2:#x}/-1")
        if op.floods:
            self.coletor.arrancar()
            self._fim.append(self.coletor.parar)
            for br in (self.sn, self.ac):
                br.ativar_sflow(f"127.0.0.1:{op.porta_sflow}", op.amostragem)
                self._fim.append(br.desativar_sflow)
        if op.qos:
            self.qos_ativo = self.atuador.ler_police(10) > 0   # VNFs em modo cadeia?
            if self.qos_ativo:
                self.atuador.aplicar(self.politica.p, {"ef", "af4", "be", "le", "bulk"})
        if op.sessoes:
            self.gestor = sessoes.GestorSessoes(sessoes.FirewallSessoes(), sessoes.Utilizadores(),
                                                op.sessoes_duracao, op.sessoes_inatividade)
            self._fim.append(sessoes.arrancar(self.gestor))
        if op.porta_metricas:
            self._fim.append(self._servidor_metricas(op.porta_metricas))
        threading.Thread(target=self._ciclo, daemon=True, name="controlador").start()
        eventos.registar("controlador", "ligado",
                         "controlador ligado (" + ", ".join(
                             x for x, on in [("QoS dinâmico", op.qos and self.qos_ativo),
                                             ("floods A1/A2", op.floods), ("sessões", op.sessoes)] if on)
                         + ")" + ("" if self.qos_ativo or not op.qos else
                                  "; VNFs em modo transparente: QoS em espera"))
        return self

    def parar(self) -> None:
        self._parar.set()
        time.sleep(min(self.op.periodo, 1.0) + 0.1)
        self.sn.apagar_regras(f"cookie={COOKIE_A1:#x}/-1")
        self.ac.apagar_regras(f"cookie={COOKIE_A2:#x}/-1")
        for cli in self.limitados:
            self.ac.apagar_meter(self.of_cli[cli])
        if self.qos_ativo and self.atuador.ler_police(10) > 0:
            self.atuador.aplicar(self.op.base, {"ef", "af4", "be", "le", "bulk"})
        for f in reversed(self._fim):
            try:
                f()
            except Exception:  # noqa: BLE001
                pass
        eventos.registar("controlador", "desligado",
                         "controlador desligado: regras temporárias apagadas e parâmetros da C2 repostos")

    # ================================================================ ciclo
    def _ciclo(self) -> None:
        erros = {}
        while not self._parar.is_set():
            t0 = time.time()
            try:
                self.passo()
            except Exception as e:  # noqa: BLE001
                tipo = type(e).__name__
                if erros.get(tipo, 0) % 30 == 0:   # não encher o ecrã com o mesmo erro
                    eventos.registar("controlador", "erro", f"erro no ciclo: {tipo}: {e}")
                erros[tipo] = erros.get(tipo, 0) + 1
            self._parar.wait(max(0.05, self.op.periodo - (time.time() - t0)))

    def _ex_txt(self, vnf: str, c: str) -> str:
        rc, out = self.ex(vnf, c)
        return out if rc == 0 else ""

    def passo(self) -> None:
        agora = time.time()
        self.obs = {"t": round(agora, 3)}
        dt, amostras = self.coletor.janela() if self.op.floods else (self.op.periodo, {})
        self.obs["dt"] = round(dt, 3)
        medidas = self._medir_vnfs(dt) if self.op.qos else None
        if medidas is not None:
            self._observar_qos(medidas)
        if medidas is not None and self.qos_ativo and self.op.atuar:
            self._qos(medidas)
        elif self.op.qos and not self.qos_ativo and self.atuador.ler_police(10) > 0:
            self.qos_ativo = True   # as VNFs passaram a modo cadeia depois do arranque
            self.politica = PoliticaQoS(self.op.base)
            eventos.registar("controlador", "qos", "VNFs em modo cadeia: QoS dinâmico ativo")
        if self.op.floods:
            self._a1(dt, amostras, agora)
            self._a2(dt, amostras, agora)
        self._publicar(agora, dt, amostras, medidas)
        if self.op.observador:
            self._observar_fw(agora)
            self.op.observador(self.obs)

    def _observar_qos(self, m: Medida) -> None:
        self.obs["qos"] = {
            "taxa_mbps": {c: round(v, 4) for c, v in m.taxa.items()},
            "ef_descartes_s": round(m.ef_descartes / m.dt, 2) if m.dt > 0 else 0,
            "af42_frac": round(m.af42_pacotes / m.af41_pacotes, 4) if m.af41_pacotes else 0.0,
            "af4_uso": round(m.taxa.get("af4", 0) / self.politica.p.af4, 4),
        }

    def _observar_fw(self, agora: float) -> None:
        """Pacotes/s de cada contador da firewall (para calibrar o SUSPEITO_PPS)."""
        try:
            c = cnt.firewall(self._ex_txt)
        except (ValueError, TypeError):
            return
        ant, self.fw_ant = self.fw_ant, (agora, c)
        if ant and agora > ant[0]:
            self.obs["fw_pps"] = {k: round((v - ant[1].get(k, 0)) / (agora - ant[0]), 1) for k, v in c.items()}

    # ================================================================ QoS
    def _medir_vnfs(self, dt: float):
        po = cnt.regras(self._ex_txt, "po")
        sc = cnt.scheduler(self._ex_txt)
        atual = {"po": po, "sc": sc, "t": time.time()}
        ant, self.anterior = self.anterior, atual
        if not po or not sc or ant is None or not ant["po"]:
            return None
        d = cnt.diferenca({"po": po, "sc": sc}, {"po": ant["po"], "sc": ant["sc"]})
        dt = atual["t"] - ant["t"]
        negativos = [v for x in d.values() for r in x.values() for k, v in r.items()
                     if k in ("pacotes", "bytes", "descartes") and v < 0]
        if negativos or dt <= 0:   # contadores voltaram a zero (VNF reconfigurada)
            return None
        taxa = {c: d["sc"].get(c, {}).get("bytes", 0) * 8 / dt / 1e6 for c in ("ef", "af4", "be", "le")}
        g = lambda r, k: d["po"].get(r, {}).get(k, 0)  # noqa: E731
        return Medida(dt=dt, taxa=taxa, ef_descartes=g("ef", "descartes"),
                      af41_pacotes=g("af41", "pacotes"), af42_pacotes=g("af41_excesso_af42", "pacotes"),
                      bulk_pacotes={f"cli-bulk{k}": g(f"le_cli_bulk{k}", "pacotes") for k in (1, 2, 3)})

    def _qos(self, m: Medida) -> None:
        alts = self.politica.passo(m)
        if not alts:
            return
        self.atuador.aplicar(self.politica.p, {a.parametro for a in alts})
        nomes = {"ef": "EF (VoIP)", "af4": "AF4 (vídeo)", "be": "BE (web)", "le": "LE", "bulk": "bulk por cliente"}
        for a in alts:
            self.contagem["alteracoes"] += 1
            eventos.registar("controlador", "qos",
                             f"{nomes[a.parametro]}: {a.antes:g} → {a.depois:g} Mbit/s ({a.motivo})",
                             parametro=a.parametro, antes=a.antes, depois=a.depois, motivo=a.motivo)

    # ================================================================ A1
    def _a1(self, dt: float, amostras: dict, agora: float) -> None:
        pps = {}
        destinos = {}
        for (entrada, origem), e in amostras.items():
            if entrada == self.if_r2 and origem:
                pps[origem] = pps.get(origem, 0) + e.pps(dt)
                destinos.setdefault(origem, set()).update(e.destinos)
        externos = {ip: v for ip, v in pps.items()
                    if ip not in self.servidores and not self._na_rede_clientes(ip)}
        por_sflow = self.det_a1.passo(externos)
        self.obs["a1"] = {"pps_por_origem": {ip: round(v, 1) for ip, v in pps.items()},
                          "externos": sorted(externos)}
        try:
            suspeitos = {ip for ip, _ in cnt.conjunto(self._ex_txt, "suspeitos")
                         if not self._na_rede_clientes(ip)}
        except (ValueError, TypeError):
            suspeitos = set()
        for ip in por_sflow:
            self.primeiro.setdefault(("A1", ip), {}).setdefault("sflow", agora)
        for ip in suspeitos:
            self.primeiro.setdefault(("A1", ip), {}).setdefault("firewall", agora)
        self.obs["a1"].update(suspeitos=sorted(suspeitos), confirmados_sflow=sorted(self.det_a1.confirmadas))
        if not self.op.atuar:
            return
        for ip in (por_sflow | suspeitos) - set(self.bloqueios):
            dets = self.primeiro.get(("A1", ip), {})
            quem = quem_primeiro(dets)
            self.sn.add_regra(f"cookie={COOKIE_A1:#x},priority=300,ip,in_port={self.of_r2},nw_src={ip},"
                              f"idle_timeout={self.op.a1_idle},actions=drop")
            self.bloqueios[ip] = {"desde": agora, "detetor": quem, "pps": round(pps.get(ip, 0)),
                                  "detetores": sorted(dets), "destinos": sorted(destinos.get(ip, []))[:5]}
            self.contagem["A1"] += 1
            sfl = f"sFlow ~{pps.get(ip, 0):,.0f} pps".replace(",", " ")
            eventos.registar("controlador", "a1_bloqueio",
                             f"A1: {ip} bloqueado no ovs-sn, à entrada da cadeia "
                             f"({sfl}; firewall: {'suspeito' if ip in suspeitos else 'ainda não'}; "
                             f"detetado primeiro por {quem})",
                             ip=ip, detetor=quem, detetores={k: round(v - agora, 3) for k, v in dets.items()},
                             pps=round(pps.get(ip, 0)), destinos=sorted(destinos.get(ip, []))[:5])
        # regras que expiraram (idle_timeout): o ataque parou
        ativas = {r.get("nw_src") for r in self.sn.regras(COOKIE_A1)}
        for ip in [ip for ip in self.bloqueios if ip not in ativas]:
            info = self.bloqueios.pop(ip)
            self.det_a1.esquecer_chave(ip)
            self.primeiro.pop(("A1", ip), None)
            eventos.registar("controlador", "a1_fim",
                             f"A1: bloqueio de {ip} saiu ({self.op.a1_idle} s sem pacotes; "
                             f"durou {agora - info['desde']:.0f} s)", ip=ip, duracao_s=round(agora - info["desde"]))
        for ip, info in self.bloqueios.items():
            info["pps_atual"] = round(pps.get(ip, 0))

    @staticmethod
    def _na_rede_clientes(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in REDE_CLIENTES
        except ValueError:
            return False

    # ================================================================ A2
    def _a2(self, dt: float, amostras: dict, agora: float) -> None:
        op = self.op
        est = self.ac.estatisticas()
        ant, self.portas_ant = self.portas_ant, (agora, est)
        cont, sfl, info = {}, {}, {}
        if ant:
            dtp = agora - ant[0]
            for cli, of in self.of_cli.items():
                a, b = ant[1].get(of), est.get(of)
                if a and b and dtp > 0:
                    env = b["rx_pkts"] - a["rx_pkts"]          # pacotes que o cliente enviou
                    rec = b["tx_pkts"] - a["tx_pkts"]          # pacotes que lhe foram entregues
                    mbps = (b["rx_bytes"] - a["rx_bytes"]) * 8 / dtp / 1e6
                    pps = env / dtp
                    resp = rec / env if env > 0 else 1.0
                    cont[cli] = self._a2_valor(mbps, pps, resp)
                    info[cli] = {"mbps": round(mbps, 2), "pps": round(pps), "resposta": round(resp, 3)}
        por_cli = {}
        for (entrada, origem), e in amostras.items():
            cli = self.if_cli.get(entrada)
            if cli:
                x = por_cli.setdefault(cli, {"mbps": 0.0, "pps": 0.0, "destinos": set(), "protos": set(),
                                             "enviados": 0.0, "por_destino": {}})
                x["mbps"] += e.mbps(dt)
                x["pps"] += e.pps(dt)
                x["enviados"] += e.pacotes
                x["destinos"] |= e.destinos
                x["protos"] |= e.protos
                for d, n in e.por_destino.items():
                    x["por_destino"][d] = x["por_destino"].get(d, 0) + n
        for cli, x in por_cli.items():
            # resposta pelo sFlow: pacotes vindos dos destinos deste cliente para ele, amostrados
            # à entrada do sw-acesso (cada pacote só passa lá uma vez), / pacotes que ele enviou
            ip = self.ip_cli[cli]
            rec = sum(e.por_destino.get(ip, 0) for (ent, orig), e in amostras.items()
                      if ent == self.if_up and orig in x["por_destino"])
            x["resposta"] = rec / x["enviados"] if x["enviados"] else 1.0
            sfl[cli] = self._a2_valor(x["mbps"], x["pps"], x["resposta"])
        novos_c = self.det_a2_cont.passo(cont)
        novos_s = self.det_a2_sflow.passo(sfl)
        self.obs["a2"] = {
            "contadores": info,
            "sflow": {c: {"mbps": round(x["mbps"], 3), "pps": round(x["pps"], 1),
                          "resposta": round(x["resposta"], 3)} for c, x in por_cli.items()},
            "confirmados": sorted(self.det_a2_cont.confirmadas | self.det_a2_sflow.confirmadas)}
        if not self.op.atuar:
            return
        for cli in novos_c:
            self.primeiro.setdefault(("A2", cli), {}).setdefault("contadores", agora)
        for cli in novos_s:
            self.primeiro.setdefault(("A2", cli), {}).setdefault("sflow", agora)
        for cli in (novos_c | novos_s) - set(self.limitados):
            self._limitar(cli, agora, info.get(cli, {}), por_cli.get(cli, {}))
        # limites que acabaram (hard_timeout)
        ativas = {int(r["in_port"]) for r in self.ac.regras(COOKIE_A2) if "in_port" in r}
        for cli in [c for c in self.limitados if self.of_cli[c] not in ativas]:
            x = self.limitados.pop(cli)
            self.ac.apagar_meter(self.of_cli[cli])
            self.det_a2_cont.esquecer_chave(cli)
            self.det_a2_sflow.esquecer_chave(cli)
            self.primeiro.pop(("A2", cli), None)
            eventos.registar("controlador", "a2_fim",
                             f"A2: {cli} sai da {'limitação' if x['modo'] == 'limitar' else 'quarentena'} "
                             f"ao fim de {op.a2_duracao} s; se o flood continuar, volta a ser apanhado",
                             cliente=cli)
        for cli, x in self.limitados.items():
            x["atual"] = info.get(cli, {})

    def _a2_valor(self, mbps: float, pps: float, resposta: float) -> float:
        """Valor normalizado do A2 (1 = limiar): débito ou pacotes/s acima do limiar e quase
        sem resposta. Um upload legítimo (TCP) enche a ligação tanto como um flood, mas recebe
        ACKs (~1 por cada 2 segmentos); um flood para uma porta que não responde não recebe nada."""
        if resposta >= self.op.a2_resposta:
            return 0.0
        return max(mbps / self.op.a2_mbps, pps / self.op.a2_pps)

    def _limitar(self, cli: str, agora: float, cont: dict, sfl: dict) -> None:
        op, of = self.op, self.of_cli[cli]
        modo = op.a2_modo
        if modo == "limitar":
            try:
                self.ac.add_meter(of, op.a2_kbps, max(32, op.a2_kbps // 8))
                acao = f"meter:{of},NORMAL"
            except RuntimeError as e:
                modo, acao = "quarentena", "drop"
                eventos.registar("controlador", "aviso",
                                 f"meters OpenFlow indisponíveis no sw-acesso ({e}); a usar quarentena")
        else:
            acao = "drop"
        self.ac.add_regra(f"cookie={COOKIE_A2:#x},priority=300,in_port={of},"
                          f"hard_timeout={op.a2_duracao},actions={acao}")
        dets = self.primeiro.get(("A2", cli), {})
        quem = quem_primeiro(dets)
        utilizador = ""
        if self.gestor:
            e = self.gestor.estado_ip(self.ip_cli[cli])
            utilizador = e.get("utilizador", "") if e.get("autenticado") else ""
        self.limitados[cli] = {"desde": agora, "modo": modo, "detetor": quem, "medido": cont,
                               "destinos": sorted(sfl.get("destinos", []))[:5], "utilizador": utilizador}
        self.contagem["A2"] += 1
        oque = f"limitado a {op.a2_kbps / 1000:g} Mbit/s" if modo == "limitar" else "em quarentena (drop)"
        protos = {1: "ICMP", 6: "TCP", 17: "UDP"}
        pr = "/".join(protos.get(p, str(p)) for p in sorted(sfl.get("protos", [])))
        dest = ", ".join(sorted(sfl.get("destinos", []))[:3])
        eventos.registar("controlador", "a2_limite",
                         f"A2: {cli} ({self.ip_cli[cli]}{', utilizador ' + utilizador if utilizador else ''}) "
                         f"a enviar {cont.get('mbps', 0):g} Mbit/s / {cont.get('pps', 0)} pps"
                         + (f" para {dest} ({pr})" if dest else "")
                         + (f", quase sem resposta ({cont['resposta']:.0%} dos pacotes de volta)"
                            if "resposta" in cont else "")
                         + f": {oque} no sw-acesso durante {op.a2_duracao} s (detetado primeiro por {quem})",
                         cliente=cli, ip=self.ip_cli[cli], modo=modo, detetor=quem,
                         detetores={k: round(v - agora, 3) for k, v in dets.items()}, **cont)

    # ================================================================ estado
    def _publicar(self, agora: float, dt: float, amostras: dict, medidas) -> None:
        pol = self.politica
        top = sorted(((k, e) for k, e in amostras.items()), key=lambda kv: -kv[1].pacotes)[:8]
        nomes_if = {self.if_r2: "ovs-sn:r2", **{i: f"sw-acesso:{c}" for i, c in self.if_cli.items()}}
        self.estado = {
            "t": round(agora, 3), "hora": time.strftime("%H:%M:%S"),
            "qos_ativo": self.qos_ativo,
            "parametros": pol.p.dict(), "base": self.op.base.dict(),
            "taxas_mbps": {c: round(v, 3) for c, v in pol.media.items()},
            "folga_mbps": round(pol.folga(), 3), "bulk_ativos": pol.clientes_bulk_ativos(),
            "bloqueios": self.bloqueios, "limitados": self.limitados,
            "sflow": {"datagramas": self.coletor.datagramas, "amostras": self.coletor.amostras,
                      "top": [{"entrada": nomes_if.get(k[0], k[0]), "origem": k[1],
                               "pps": round(e.pps(dt)), "mbps": round(e.mbps(dt), 3)} for k, e in top]},
            "sessoes": self.gestor.listar() if self.gestor else [],
            "contagem": self.contagem,
        }
        ESTADO.parent.mkdir(parents=True, exist_ok=True)
        tmp = ESTADO.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.estado, ensure_ascii=False, default=list))
        tmp.replace(ESTADO)
        if self.op.registo:
            novo = not self.op.registo.exists()
            with open(self.op.registo, "a", newline="") as f:
                w = csv.writer(f)
                if novo:
                    w.writerow(["t", "ef", "af4", "be", "le", "bulk", "taxa_ef", "taxa_af4", "taxa_be",
                                "taxa_le", "folga", "bulk_ativos", "bloqueios", "limitados"])
                p, tx = pol.p, pol.media
                w.writerow([round(agora, 2), p.ef, p.af4, p.be, p.le, p.bulk,
                            *(round(tx.get(c, 0), 3) for c in ("ef", "af4", "be", "le")),
                            round(pol.folga(), 3), pol.clientes_bulk_ativos(),
                            len(self.bloqueios), len(self.limitados)])

    def metricas(self) -> str:
        e, linhas = self.estado, []

        def m(nome, valor, tipo="gauge", **lab):
            if f"# TYPE {nome} " not in "\n".join(linhas):
                linhas.append(f"# TYPE {nome} {tipo}")
            lab_txt = ",".join(f'{k}="{v}"' for k, v in lab.items())
            linhas.append(f"{nome}{{{lab_txt}}} {valor}" if lab_txt else f"{nome} {valor}")

        for k, v in e.get("parametros", {}).items():
            m("qosi_ctl_parametro_mbps", v, parametro=k)
        for k, v in e.get("taxas_mbps", {}).items():
            m("qosi_ctl_taxa_mbps", v, classe=k)
        m("qosi_ctl_folga_mbps", e.get("folga_mbps", 0))
        m("qosi_ctl_bloqueios_ativos", len(e.get("bloqueios", {})))
        m("qosi_ctl_limitados_ativos", len(e.get("limitados", {})))
        m("qosi_ctl_sessoes_ativas", len(e.get("sessoes", [])))
        m("qosi_ctl_sflow_amostras_total", e.get("sflow", {}).get("amostras", 0), "counter")
        m("qosi_ctl_alteracoes_total", self.contagem["alteracoes"], "counter")
        for a in ("A1", "A2"):
            m("qosi_ctl_mitigacoes_total", self.contagem[a], "counter", ataque=a)
        return "\n".join(linhas) + "\n"

    def _servidor_metricas(self, porta: int):
        ctl = self

        class Pedido(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                rota = self.path.split("?")[0].rstrip("/")
                if rota in ("", "/metrics"):
                    corpo, tipo = ctl.metricas().encode(), "text/plain; version=0.0.4"
                elif rota == "/estado":
                    corpo = json.dumps(ctl.estado, ensure_ascii=False, default=list).encode()
                    tipo = "application/json"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", tipo)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = ThreadingHTTPServer(("0.0.0.0", porta), Pedido)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True, name="metricas-ctl").start()

        def fim():
            srv.shutdown()
            srv.server_close()
        return fim


def main() -> int:
    ap = argparse.ArgumentParser(description="controlador do TP3 (C3)")
    ap.add_argument("--sem-qos", action="store_true", help="não mexe no policer nem no scheduler")
    ap.add_argument("--sem-floods", action="store_true", help="sem deteção/mitigação A1/A2")
    ap.add_argument("--sem-sessoes", action="store_true", help="não corre o gestor de sessões")
    ap.add_argument("--a2", choices=["limitar", "quarentena"], default="limitar")
    ap.add_argument("--a2-kbps", type=int, default=1000)
    ap.add_argument("--a2-duracao", type=int, default=30)
    ap.add_argument("--amostragem", type=int, default=64, help="sFlow: 1 em cada N pacotes")
    ap.add_argument("--registo", type=Path, help="CSV com parâmetros e taxas a cada segundo")
    a = ap.parse_args()
    op = Opcoes(qos=not a.sem_qos, floods=not a.sem_floods, sessoes=not a.sem_sessoes,
                a2_modo=a.a2, a2_kbps=a.a2_kbps, a2_duracao=a.a2_duracao, amostragem=a.amostragem,
                registo=a.registo)
    ctl = Controlador(op).arrancar()
    print(f"estado: {ESTADO}  |  eventos: {eventos.FICHEIRO}  |  métricas: http://0.0.0.0:{op.porta_metricas}/metrics")
    print("Ctrl+C para desligar (apaga as regras temporárias e repõe os parâmetros da C2)", flush=True)
    parar = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: parar.set())
    parar.wait()
    ctl.parar()
    return 0


if __name__ == "__main__":
    sys.exit(main())
