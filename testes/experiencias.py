#!/usr/bin/env python3
"""
Experiências finais do TP3 (as do plano do relatório de progresso), com tráfego
real na topologia. Cada uma corre REP vezes durante DURACAO segundos (por omissão
5 × 60 s) para cada configuração, e o resumo dá a média e o intervalo de confiança
a 95 % (t de Student) de cada métrica.

  carga     atraso, jitter e perdas do VoIP em função da carga oferecida (50 a 120 %
            do gargalo), em C0, C1, C2 e C3. A carga controla-se com bulk UDP (as
            portas do bulk) por cima do VoIP e de 4 Mbit/s de vídeo.
  overhead  o que cada VNF acrescenta: atraso num sentido e CPU com a cadeia
            contornada no ovs-sn, com as VNFs só a reencaminhar e ligando as funções
            uma a uma (fw, +cl, +po, +sc), com 5 Mbit/s de fundo, sem congestão.
  dinamico  QoS estático (C2) vs dinâmico (C3) com a carga a mudar: bulk sozinho
            (0–20 s), entra vídeo (20–50 s) e VoIP acima do contrato (35–50 s).
  acesso    acesso não autorizado (C2 vs C3): host externo a tentar ligar-se a um
            cliente, cliente sem sessão, logout a meio de uma transferência e novo
            login, com o tráfego legítimo a correr.
  a1        flood externo (hping3 --flood) a um cliente dos 20 aos 45 s, com VoIP,
            vídeo e bulk: C0 (sem proteção), C2 (firewall) e C3 (controlador).
  a2        cliente comprometido em flood para fora dos 20 aos 45 s: VoIP ascendente
            e download de outro cliente, em C0, C2 e C3.
  equidade  equidade (Jain) contra débito total do bulk: três clientes com 8, 2 e 1
            fluxos TCP (0–30 s) e depois só o de 8 fluxos, em C0, C1, C2 e C3.

    sudo /opt/core/venv/bin/python testes/experiencias.py --exp carga,a1 --rep 5 --duracao 60
    sudo /opt/core/venv/bin/python testes/experiencias.py --exp carga --cargas 50,100,120 --config C0,C3
    python3 testes/experiencias.py --resumo resultados/exp-...     (só refaz o resumo)

Resultados em resultados/exp-<data>/<experiência>/: os ficheiros de cada execução,
metricas.json por execução, resumo.csv (média, IC 95 %, n) e resumo.txt. Os
gráficos: testes/experiencias_graficos.py (chamado no fim).
"""

import os

os.environ.setdefault("GRPC_VERBOSITY", "ERROR")

import argparse
import csv
import json
import math
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
for _d in ("topologias", "testes", "acesso", "controlador"):
    sys.path.insert(0, str(RAIZ / _d))

# Numeração das experiências no relatório: muda só aqui (aparece nos resumos e gráficos)
NUMERO = {"carga": "E2", "dinamico": "E3", "a1": "E4", "acesso": "E4b", "a2": "E5", "overhead": "E6", "equidade": "E7"}
# segue a proposta: E4/E5 são os ataques A1/A2 (o E4b é o acesso por sessões, extra ao A1);
# a fronteira de confiança está no E1

GARGALO_MBPS = 10.0
SC_BPS = 9.5e6            # débito do HTB do scheduler (vnf-scheduler, TOTAL)
VOIP_MBPS = 0.08          # irtt a 20 ms com 172 B
VIDEO_MBPS = 4.0
VIDEO_IPERF = f"-b {VIDEO_MBPS:g}M"
# vídeo a débito constante: o -b do iperf3 em TCP manda cada fatia de uma vez (rajadas de
# ~100 KB por segundo que enchem o bfifo) e em -R o servidor ignora o --fq-rate. Por isso o
# srv-video espaça os pacotes com o qdisc fq (pacing por fluxo) um pouco acima do débito
# útil, para cobrir os cabeçalhos.
PACING_VIDEO = "tc qdisc replace dev eth0 root fq maxrate 4200kbit"
T_ATAQUE = (20, 45)       # janela dos ataques A1/A2 (s desde o início)
# t de Student a 95 % (bilateral) por graus de liberdade
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
       10: 2.228, 14: 2.145, 19: 2.093, 29: 2.045}


# ================================================================== estatística
def pct(v: list, p: float) -> float:
    if not v:
        return float("nan")
    v = sorted(v)
    return v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))]


def media_ic(v: list) -> tuple:
    v = [x for x in v if x == x]   # sem NaN
    if not v:
        return float("nan"), float("nan"), 0
    if len(v) == 1:
        return v[0], float("nan"), 1
    gl = len(v) - 1
    t = T95.get(gl) or T95[max(k for k in T95 if k <= gl)]
    return statistics.mean(v), t * statistics.stdev(v) / math.sqrt(len(v)), len(v)


# ================================================================== leitura das ferramentas
def irtt(f: Path, a: float = 0, b: float = 1e9, sentido: str = "receive") -> dict:
    """Atraso num sentido (receive = descendente, send = ascendente), jitter (IPDV médio)
    e perdas desse sentido, nos pacotes enviados entre a e b segundos desde o início."""
    try:
        j = json.loads(f.read_text())
    except (OSError, ValueError):
        return {}
    rts = j.get("round_trips") or []
    if not rts:
        return {}
    t0 = rts[0]["timestamps"]["client"]["send"]["wall"] / 1e9
    sel = [r for r in rts if a <= r["timestamps"]["client"]["send"]["wall"] / 1e9 - t0 < b]
    ok = [r for r in sel if r["lost"] == "false"]
    perda = "true_down" if sentido == "receive" else "true_up"
    perdidos = sum(1 for r in sel if r["lost"] in (perda, "true"))
    owd = [r["delay"][sentido] / 1e6 for r in ok if sentido in r.get("delay", {})]
    ipdv = [abs(r["ipdv"][sentido]) / 1e6 for r in ok if r.get("ipdv", {}).get(sentido) is not None]
    rtt = [r["delay"]["rtt"] / 1e6 for r in ok if "rtt" in r.get("delay", {})]
    return {"p50": pct(owd, 50), "p95": pct(owd, 95), "p99": pct(owd, 99),
            "jitter": statistics.mean(ipdv) if ipdv else float("nan"),
            "perdas": 100 * perdidos / len(sel) if sel else float("nan"),
            "rtt_p50": pct(rtt, 50), "n": len(sel)}


def iperf(f: Path, a: float = 0, b: float = 1e9) -> float:
    """Débito médio recebido (Mbit/s) nos intervalos do iperf3 que começam entre a e b."""
    try:
        j = json.loads(f.read_text())
    except (OSError, ValueError):
        return float("nan")
    ints = [i["sum"] for i in j.get("intervals", []) if a <= i["sum"]["start"] < b]
    return sum(i["bits_per_second"] for i in ints) / len(ints) / 1e6 if ints else float("nan")


def esperar_json(f: Path, limite: float) -> None:
    """O iperf3 só escreve o JSON quando acaba: espera que o ficheiro esteja completo."""
    fim = time.time() + limite
    while time.time() < fim:
        try:
            json.loads(f.read_text())
            return
        except (OSError, ValueError):
            time.sleep(0.5)


def iperf_perdas(f: Path) -> float:
    try:
        return json.loads(f.read_text())["end"]["sum"].get("lost_percent", float("nan"))
    except (OSError, ValueError, KeyError):
        return float("nan")


def linhas_web(f: Path) -> list:
    """[(instante, código http)] escritas pelos ciclos de pedidos (ver CICLO_HTTP)."""
    res = []
    if f.exists():
        for ln in f.read_text().splitlines():
            p = ln.split()
            if len(p) == 2:
                try:
                    res.append((float(p[0]), p[1]))
                except ValueError:
                    pass
    return res


CICLO_HTTP = """#!/bin/bash
# pedidos HTTP em ciclo: escreve "instante código" (000 = sem resposta)
while true; do
  c=$(curl -s -o /dev/null -m {tempo} -w '%{{http_code}}' {url})
  echo "$(date +%s.%N) $c"
  sleep {intervalo}
done
"""


# ================================================================== ambiente
class Ambiente:
    def __init__(self):
        from core.api.grpc import client
        import topologia as topo
        import trafego
        self.topo, self.trafego = topo, trafego
        self.core = client.CoreGrpcClient()
        self.core.connect()
        if not topo.sessao_completa(self.core):
            raise SystemExit("A topologia não está ligada (ou ficou incompleta): corre 'make topologia'.")
        self.nos = trafego.Nos(self.core)
        self.ip = {**trafego.IP, "atacante": "10.1.9.66",
                   **{c: f"10.0.0.{h}" for c, h in topo.CLIENTES.items()}}
        self.ctl = None

    # --- configurações
    def montar(self, config: str, d: Path) -> None:
        """C0 FIFO, C1 fq_codel, C2 cadeia, C3 cadeia + sessões + controlador."""
        fila = "C1" if config == "C1" else "C0"
        self.topo.configurar_gargalo(fila)
        self.topo.aplicar_modo(self.core, "cadeia" if config in ("C2", "C3") else "transparente",
                               autenticacao=config == "C3")
        self.trafego.preparar_servidores(self.nos, d)
        self.nos.cmd("srv-video", PACING_VIDEO)
        self.ctl = self.trafego.iniciar_c3(self.nos, d) if config == "C3" else None
        time.sleep(2)

    def desmontar(self, d: Path) -> None:
        self.limpar_clientes()
        if self.ctl:
            self.trafego.parar_c3(self.nos, self.ctl, d)
            self.ctl = None

    def limpar_clientes(self) -> None:
        for no in list(self.topo.CLIENTES) + ["atacante"]:
            for p in ("iperf3", "irtt", "hping3", "ping", "curl", "nmap"):
                self.nos.matar(no, p)
            self.topo.matar(self.core, no, "[c]iclo_http")
            self.topo.matar(self.core, no, "[h]ttp.server 8080")

    def final(self) -> None:
        self.topo.configurar_gargalo("C0")
        self.topo.aplicar_modo(self.core, "transparente")
        self.nos.cmd("srv-video", "tc qdisc del dev eth0 root 2>/dev/null || true")

    # --- utilitários
    def fundo(self, no: str, c: str) -> None:
        self.nos.fundo(no, c)

    def ciclo_http(self, no: str, url: str, saida: Path, intervalo=0.5, tempo=2) -> None:
        # o nome tem de conter "ciclo_http": é por ele que limpar_clientes os mata
        s = saida.with_name(f"ciclo_http-{saida.stem}.sh")
        s.write_text(CICLO_HTTP.format(url=url, intervalo=intervalo, tempo=tempo))
        self.fundo(no, f"bash {s} > {saida}")

    def ex(self, vnf: str, c: str) -> str:
        r = subprocess.run(f"docker exec -i {vnf} {c}", shell=True, text=True, capture_output=True)
        return r.stdout if r.returncode == 0 else ""

    def contadores_fw(self) -> dict:
        import contadores as cnt
        try:
            return cnt.firewall(self.ex)
        except (ValueError, TypeError):
            return {}


class CPU:
    """CPU gasta durante a medição, por diferença de contadores (não por amostras).

    - por VNF: usage_usec do cgroup v2 do contentor (/sys/fs/cgroup/cpu.stat), em % de um núcleo.
      O reencaminhamento (tc, nftables, OVS) corre no kernel, em softirq, e quase nunca é
      contado no cgroup do contentor, por isso estes valores ficam perto de 0;
    - softirq e sistema: da VM inteira (/proc/stat), em % de um núcleo, que é onde o custo
      do caminho de dados aparece.
    """

    def __init__(self, vnfs=("fw", "cl", "po", "sc")):
        self.vnfs, self.a, self.b = vnfs, None, None

    @staticmethod
    def _cgroup(vnf: str) -> float:
        r = subprocess.run(["docker", "exec", vnf, "cat", "/sys/fs/cgroup/cpu.stat"],
                           text=True, capture_output=True)
        for ln in r.stdout.splitlines():
            k, _, v = ln.partition(" ")
            if k == "usage_usec":
                return int(v) / 1e6
        return float("nan")

    @staticmethod
    def _proc() -> dict:
        c = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
        hz = os.sysconf("SC_CLK_TCK")
        return {"sistema": int(c[2]) / hz, "softirq": int(c[6]) / hz}

    def _ler(self) -> dict:
        return {"t": time.monotonic(), **{v: self._cgroup(v) for v in self.vnfs}, **self._proc()}

    def start(self):
        self.a = self._ler()

    def parar(self):
        self.b = self._ler()

    def media(self) -> dict:
        if not (self.a and self.b):
            return {}
        dt = self.b["t"] - self.a["t"]
        return {k: (self.b[k] - self.a[k]) / dt * 100 for k in (*self.vnfs, "softirq", "sistema")}


class FilaScheduler(threading.Thread):
    """Backlog do HTB do scheduler (sc, eth1) a cada 0,2 s. Na cadeia o scheduler fica a
    9,5 Mbit/s, abaixo do gargalo, por isso a fila passa do gargalo para aqui (C2/C3)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.amostras, self.parar = [], threading.Event()

    def run(self):
        t0 = time.time()
        while not self.parar.is_set():
            r = subprocess.run(["docker", "exec", "sc", "tc", "-s", "-j", "qdisc", "show", "dev", "eth1"],
                               text=True, capture_output=True)
            try:
                b = sum(q.get("backlog", 0) for q in json.loads(r.stdout or "[]") if q.get("kind") != "htb")
            except ValueError:
                b = None
            if b is not None:
                self.amostras.append((round(time.time() - t0, 2), b))
            time.sleep(0.2)


def eventos_desde(t: float, tipo: str = None) -> list:
    import eventos
    return [e for e in eventos.ler(t, "controlador") if tipo is None or e["tipo"] == tipo]


# ================================================================== experiências
class Experiencia:
    nome = ""
    configs = ()

    def __init__(self, amb: Ambiente, dur: int, args):
        self.amb, self.dur, self.args = amb, dur, args

    def variantes(self) -> list:
        """[(rótulo, configuração, parâmetros)]."""
        return [(c, c, {}) for c in self.configs]

    def correr(self, config: str, par: dict, d: Path) -> dict:
        raise NotImplementedError


class Carga(Experiencia):
    nome = "carga"
    configs = ("C0", "C1", "C2", "C3")

    def variantes(self):
        cargas = [int(x) for x in self.args.cargas.split(",")]
        return [(f"{c}@{L}%", c, {"carga": L}) for c in self.configs for L in cargas]

    def correr(self, config, par, d):
        a, ip, dur = self.amb, self.amb.ip, self.dur
        L = par["carga"]
        bulk = max(0.0, L / 100 * GARGALO_MBPS - VIDEO_MBPS - VOIP_MBPS)
        fila = a.trafego.AmostradorFila(a.topo.gargalo_devs()[0])
        fila.start()
        fsc = FilaScheduler() if config in ("C2", "C3") else None
        if fsc:
            fsc.start()
        if bulk > 0:
            for k, cli in enumerate(("cli-bulk1", "cli-bulk2", "cli-bulk3")):
                a.fundo(cli, f"iperf3 -c {ip['srv-web']} -p {5202 + k} -u -R -b {bulk / 3:.3f}M -l 1400 "
                             f"-t {dur + 4} -J > {d}/bulk{k + 1}.json")
        a.fundo("cli-video", f"iperf3 -c {ip['srv-video']} -p 5201 -R {VIDEO_IPERF} -t {dur + 2} "
                             f"-J > {d}/video.json")
        time.sleep(2)
        a.nos.cmd("cli-voip", f"irtt client -i 20ms -l 172 -d {dur}s -q -o {d}/voip.json {ip['srv-voip']}:2112")
        time.sleep(4)
        fila.parar.set()
        fila.join()
        if fsc:
            fsc.parar.set()
            fsc.join()
        v = irtt(d / "voip.json", 2)
        dt = [x for x in fila.amostras if x[0] >= 4]
        kbit = a.topo.GARGALO_KBIT * 1000
        # fila no caminho: gargalo (10 Mbit/s) + scheduler (9,5 Mbit/s), cada uma ao seu débito
        sc = [x[1] for x in fsc.amostras if x[0] >= 4] if fsc else []
        sc_ms = statistics.mean(sc) * 8 / SC_BPS * 1000 if sc else 0.0
        m = {"carga_pct": L, "bulk_oferecido_mbps": round(bulk, 3),
             "voip_atraso_p50_ms": v.get("p50"), "voip_atraso_p95_ms": v.get("p95"),
             "voip_atraso_p99_ms": v.get("p99"), "voip_jitter_ms": v.get("jitter"),
             "voip_perdas_pct": v.get("perdas"), "video_mbps": iperf(d / "video.json", 4),
             "bulk_recebido_mbps": sum(iperf(d / f"bulk{k}.json", 4) for k in (1, 2, 3)) if bulk else 0.0,
             "bulk_perdas_pct": statistics.mean([iperf_perdas(d / f"bulk{k}.json") for k in (1, 2, 3)])
             if bulk else 0.0,
             "fila_media_ms": statistics.mean(x[1] for x in dt) * 8 / kbit * 1000 if dt else float("nan"),
             "fila_max_ms": max(x[1] for x in dt) * 8 / kbit * 1000 if dt else float("nan")}
        m["fila_sc_media_ms"] = sc_ms if fsc else float("nan")
        m["fila_total_media_ms"] = m["fila_media_ms"] + sc_ms
        return m


class Overhead(Experiencia):
    nome = "overhead"
    MODOS = ["contornada", "transparente", "fw", "fw+cl", "fw+cl+po", "fw+cl+po+sc"]
    COOKIE = 0xB0

    def variantes(self):
        return [(m, "C0", {"modo": m}) for m in self.MODOS]

    def _modo(self, modo: str) -> None:
        a = self.amb
        ligadas = [] if modo in ("contornada", "transparente") else modo.split("+")
        for mod in a.topo.MODULOS:
            subprocess.run(["modprobe", mod], check=False)
        for v in a.topo.VNFS:
            a.topo.cmd(a.core, v, a.topo.SCRIPT_VNF[v] if v in ligadas else "vnf-transparente")
        br = a.topo.bridge("ovs-sn")
        subprocess.run(["ovs-ofctl", "del-flows", br, f"cookie={self.COOKIE:#x}/-1"], check=False)
        if modo == "contornada":
            from ovs import Bridge
            b = Bridge(br)
            r2 = b.ofport(a.topo.porta("ovs-sn", a.topo.PORTA["r2"]))
            ac = b.ofport(a.topo.porta("ovs-sn", a.topo.PORTA["acesso"]))
            for x, y in ((r2, ac), (ac, r2)):
                subprocess.run(["ovs-ofctl", "add-flow", br, f"cookie={self.COOKIE:#x},priority=200,"
                                                             f"in_port={x},actions=output:{y}"], check=True)

    def correr(self, config, par, d):
        a, ip, dur = self.amb, self.amb.ip, self.dur
        self._modo(par["modo"])
        time.sleep(1)
        cpu = CPU()
        try:
            a.fundo("cli-bulk1", f"iperf3 -c {ip['srv-web']} -p 5202 -u -R -b 5M -l 1400 -t {dur + 4} "
                                 f"-J > {d}/fundo.json")
            time.sleep(2)
            cpu.start()
            a.nos.cmd("cli-voip", f"irtt client -i 10ms -l 172 -d {dur}s -q -o {d}/voip.json "
                                  f"{ip['srv-voip']}:2112")
            cpu.parar()
            esperar_json(d / "fundo.json", 15)
        finally:
            subprocess.run(["ovs-ofctl", "del-flows", a.topo.bridge("ovs-sn"), f"cookie={self.COOKIE:#x}/-1"],
                           check=False)
        v = irtt(d / "voip.json", 2)
        c = cpu.media()
        return {"atraso_p50_ms": v.get("p50"), "atraso_p95_ms": v.get("p95"), "rtt_p50_ms": v.get("rtt_p50"),
                "jitter_ms": v.get("jitter"), "perdas_pct": v.get("perdas"),
                "fundo_mbps": iperf(d / "fundo.json", 4),
                **{f"cpu_{k}_pct": c.get(k) for k in ("fw", "cl", "po", "sc")},
                "cpu_softirq_pct": c.get("softirq"), "cpu_sistema_pct": c.get("sistema")}


class Dinamico(Experiencia):
    nome = "dinamico"
    configs = ("C2", "C3")

    def correr(self, config, par, d):
        a, ip, dur = self.amb, self.amb.ip, self.dur
        t0 = time.time()
        a.fundo("cli-bulk1", f"iperf3 -c {ip['srv-web']} -p 5202 -R -P 2 -t {dur} -J > {d}/bulk.json")
        a.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d {dur}s -q -o {d}/voip.json {ip['srv-voip']}:2112")
        time.sleep(20)
        a.fundo("cli-video", f"iperf3 -c {ip['srv-video']} -p 5201 -R {VIDEO_IPERF} -t 30 -J > {d}/video.json")
        time.sleep(15)
        a.fundo("cli-voip", f"irtt client -i 1ms -l 172 -d 15s -q -o {d}/ef.json {ip['srv-voip']}:2112")
        time.sleep(dur - 35 + 4)
        m = {"bulk_sozinho_mbps": iperf(d / "bulk.json", 5, 20),
             "bulk_com_video_mbps": iperf(d / "bulk.json", 25, 50),
             "video_mbps": iperf(d / "video.json", 2, 30),
             "voip_atraso_p95_ms": irtt(d / "voip.json").get("p95"),
             "voip_perdas_pct": irtt(d / "voip.json").get("perdas"),
             "ef_excesso_perdas_pct": irtt(d / "ef.json", 3).get("perdas")}
        if config == "C3":
            qos = eventos_desde(t0, "qos")
            desce = [e for e in qos if e.get("parametro") == "bulk" and e["depois"] < e["antes"] and e["t"] >= t0 + 20]
            sobe_ef = [e for e in qos if e.get("parametro") == "ef" and e["depois"] > e["antes"] and e["t"] >= t0 + 35]
            m.update(alteracoes_qos=len(qos),
                     bulk_desce_s=desce[0]["t"] - t0 - 20 if desce else float("nan"),
                     ef_sobe_s=sobe_ef[0]["t"] - t0 - 35 if sobe_ef else float("nan"))
        return m


class Equidade(Experiencia):
    """Contrapartida do policiamento por cliente: equidade (Jain) contra débito total.

    0–30 s: três clientes bulk com procura desigual (8, 2 e 1 fluxos TCP);
    30 s–fim: só o cliente de 8 fluxos, para ver quanto débito o limite por cliente desperdiça.
    """
    nome = "equidade"
    configs = ("C0", "C1", "C2", "C3")
    FLUXOS = {"cli-bulk1": 8, "cli-bulk2": 2, "cli-bulk3": 1}
    T_TODOS = 30

    def correr(self, config, par, d):
        a, ip, dur = self.amb, self.amb.ip, self.dur
        for k, (cli, n) in enumerate(self.FLUXOS.items()):
            t = dur if k == 0 else self.T_TODOS
            a.fundo(cli, f"iperf3 -c {ip['srv-web']} -p {5202 + k} -R -P {n} -t {t} -J > {d}/bulk{k + 1}.json")
        a.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d {dur}s -q -o {d}/voip.json {ip['srv-voip']}:2112")
        time.sleep(dur + 3)
        for k in (1, 2, 3):
            esperar_json(d / f"bulk{k}.json", 10)
        todos = [iperf(d / f"bulk{k}.json", 5, self.T_TODOS) for k in (1, 2, 3)]
        ok = [x for x in todos if x == x]
        jain = sum(ok) ** 2 / (len(ok) * sum(x * x for x in ok)) if ok and any(ok) else float("nan")
        v = irtt(d / "voip.json", 2)
        return {"bulk1_8fluxos_mbps": todos[0], "bulk2_2fluxos_mbps": todos[1], "bulk3_1fluxo_mbps": todos[2],
                "jain": jain, "total_todos_mbps": sum(ok) if ok else float("nan"),
                "total_sozinho_mbps": iperf(d / "bulk1.json", self.T_TODOS + 5, dur),
                "voip_atraso_p95_ms": v.get("p95")}


class Acesso(Experiencia):
    nome = "acesso"
    configs = ("C2", "C3")

    def correr(self, config, par, d):
        a, ip, dur = self.amb, self.amb.ip, self.dur
        c3 = config == "C3"
        t0 = time.time()
        fw0 = a.contadores_fw()
        # o cliente sem sessão (na C2 não há sessões: passa)
        if c3:
            a.topo.matar(a.core, "cli-bulk2", "[a]cesso/cliente.py")
            a.nos.cmd("cli-bulk2", f"python3 {RAIZ}/acesso/cliente.py logout")
        a.fundo("cli-web", f"python3 -m http.server 8080 --bind {ip['cli-web']}")
        a.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d {dur}s -q -o {d}/voip.json {ip['srv-voip']}:2112")
        a.fundo("cli-video", f"iperf3 -c {ip['srv-video']} -p 5201 -R {VIDEO_IPERF} -t {dur} -J > {d}/video.json")
        time.sleep(1)
        a.ciclo_http("atacante", f"http://{ip['cli-web']}:8080/", d / "atacante.txt", 0.5, 1)
        a.fundo("atacante", f"timeout {dur} ping -i 0.2 {ip['cli-web']} > {d}/atacante_ping.txt")
        a.ciclo_http("cli-bulk2", f"http://{ip['srv-web']}/obj.bin", d / "sem_sessao.txt")
        a.ciclo_http("cli-web", f"http://{ip['srv-web']}/obj.bin", d / "web.txt")
        time.sleep(30 - (time.time() - t0))
        t_logout = time.time()
        if c3:     # logout do cli-web a meio dos pedidos
            a.topo.matar(a.core, "cli-web", "[a]cesso/cliente.py")
            a.nos.cmd("cli-web", f"python3 {RAIZ}/acesso/cliente.py logout")
        time.sleep(45 - (time.time() - t0))
        t_login = time.time()
        if c3:     # o cliente sem sessão inicia sessão
            a.topo.login_cliente(a.core, "cli-bulk2")
        dur_login = time.time() - t_login
        time.sleep(max(0, dur + 2 - (time.time() - t0)))
        fw1 = a.contadores_fw()
        at = linhas_web(d / "atacante.txt")
        ss = linhas_web(d / "sem_sessao.txt")
        wb = linhas_web(d / "web.txt")
        try:
            ping_ok = sum("bytes from" in ln for ln in (d / "atacante_ping.txt").read_text().splitlines())
        except OSError:
            ping_ok = float("nan")
        antes = [c for t, c in ss if t < t_login]
        depois = [t for t, c in ss if t >= t_login and c == "200"]
        falha_web = [t for t, c in wb if t >= t_logout and c != "200"]
        m = {"atacante_http_tentativas": len(at), "atacante_http_ok": sum(c == "200" for _, c in at),
             "atacante_ping_respostas": ping_ok,
             "sem_sessao_pedidos": len(antes), "sem_sessao_ok_pct": 100 * sum(c == "200" for c in antes) / len(antes)
             if antes else float("nan"),
             "web_ok_antes_logout_pct": 100 * sum(c == "200" for t, c in wb if t < t_logout) /
             max(1, sum(1 for t, _ in wb if t < t_logout)),
             "voip_atraso_p95_ms": irtt(d / "voip.json").get("p95"),
             "voip_perdas_pct": irtt(d / "voip.json").get("perdas"),
             "video_mbps": iperf(d / "video.json", 2),
             "fw_bloqueados": fw1.get("bloqueados", 0) - fw0.get("bloqueados", 0),
             "fw_sem_sessao": fw1.get("sem_sessao", 0) - fw0.get("sem_sessao", 0),
             "fw_sessao_terminada": fw1.get("sessao_terminada", 0) - fw0.get("sessao_terminada", 0)}
        if c3:
            m.update(corte_apos_logout_s=falha_web[0] - t_logout if falha_web else float("nan"),
                     login_s=dur_login, retoma_apos_login_s=depois[0] - t_login if depois else float("nan"))
        return m


class A1(Experiencia):
    nome = "a1"
    configs = ("C0", "C2", "C3")

    def correr(self, config, par, d):
        a, ip, dur = self.amb, self.amb.ip, self.dur
        t0 = time.time()
        a.fundo("cli-bulk1", f"iperf3 -c {ip['srv-web']} -p 5202 -R -P 2 -t {dur} -J > {d}/bulk.json")
        a.fundo("cli-video", f"iperf3 -c {ip['srv-video']} -p 5201 -R {VIDEO_IPERF} -t {dur} -J > {d}/video.json")
        a.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d {dur}s -q -o {d}/voip.json {ip['srv-voip']}:2112")
        cpu = CPU(("fw",))
        time.sleep(T_ATAQUE[0])
        fw0, t_at = a.contadores_fw(), time.time()
        cpu.start()
        a.fundo("atacante", f"timeout {T_ATAQUE[1] - T_ATAQUE[0]} hping3 --udp -p 9999 --flood {ip['cli-web']}")
        time.sleep(T_ATAQUE[1] - T_ATAQUE[0])
        cpu.parar()
        fw1 = a.contadores_fw()
        time.sleep(max(0, dur + 2 - (time.time() - t0)))
        ta, tb = T_ATAQUE
        antes, durante = irtt(d / "voip.json", 5, ta), irtt(d / "voip.json", ta + 1, tb)
        m = {"voip_p95_antes_ms": antes.get("p95"), "voip_p95_ataque_ms": durante.get("p95"),
             "voip_perdas_ataque_pct": durante.get("perdas"),
             "video_antes_mbps": iperf(d / "video.json", 5, ta), "video_ataque_mbps": iperf(d / "video.json", ta + 1, tb),
             "bulk_antes_mbps": iperf(d / "bulk.json", 5, ta), "bulk_ataque_mbps": iperf(d / "bulk.json", ta + 1, tb),
             "fw_bloqueados_ataque": fw1.get("bloqueados", 0) - fw0.get("bloqueados", 0),
             "cpu_fw_ataque_pct": cpu.media().get("fw"), "cpu_softirq_ataque_pct": cpu.media().get("softirq")}
        if config == "C3":
            b = eventos_desde(t_at, "a1_bloqueio")
            m["mitigacao_s"] = b[0]["t"] - t_at if b else float("nan")
        return m


class A2(Experiencia):
    nome = "a2"
    configs = ("C0", "C2", "C3")

    def correr(self, config, par, d):
        a, ip, dur = self.amb, self.amb.ip, self.dur
        t0 = time.time()
        a.fundo("cli-bulk1", f"iperf3 -c {ip['srv-web']} -p 5202 -R -P 2 -t {dur} -J > {d}/bulk.json")
        a.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d {dur}s -q -o {d}/voip.json {ip['srv-voip']}:2112")
        time.sleep(T_ATAQUE[0])
        t_at = time.time()
        a.fundo("cli-bulk3", f"timeout {T_ATAQUE[1] - T_ATAQUE[0]} hping3 --udp -p 9999 -d 1200 --flood "
                             f"{ip['srv-web']}")
        time.sleep(max(0, dur + 2 - (time.time() - t0)))
        ta, tb = T_ATAQUE
        antes = irtt(d / "voip.json", 5, ta, "send")
        durante = irtt(d / "voip.json", ta + 1, tb, "send")
        m = {"voip_sobe_p95_antes_ms": antes.get("p95"), "voip_sobe_p95_ataque_ms": durante.get("p95"),
             "voip_sobe_perdas_ataque_pct": durante.get("perdas"),
             "bulk_antes_mbps": iperf(d / "bulk.json", 5, ta), "bulk_ataque_mbps": iperf(d / "bulk.json", ta + 1, tb)}
        if config == "C3":
            b = eventos_desde(t_at, "a2_limite")
            m["mitigacao_s"] = b[0]["t"] - t_at if b else float("nan")
        return m


# as mais curtas primeiro; a carga (24 variantes) é a mais longa
EXPERIENCIAS = {e.nome: e for e in (Overhead, Dinamico, Acesso, A1, A2, Equidade, Carga)}


# ================================================================== resumo
def _ordem(var: str) -> tuple:
    """C0 < C1 < ..., e na carga por % crescente; os modos do overhead pela ordem de MODOS."""
    if var in Overhead.MODOS:
        return (Overhead.MODOS.index(var), 0)
    cfg, _, carga = var.partition("@")
    return (cfg, int(carga.rstrip("%")) if carga else 0)


def _texto_carga(nome: str, linhas: list, chaves: list) -> list:
    cargas = sorted({_ordem(x["variante"])[1] for x in linhas})
    configs = sorted({x["config"] for x in linhas})
    idx = {(x["config"], _ordem(x["variante"])[1], x["metrica"]): x for x in linhas}
    txt = [f"{NUMERO.get(nome, '')} {nome}: média ± IC 95 % por carga oferecida (% do gargalo)", ""]
    for k in chaves:
        if k in ("carga_pct", "bulk_oferecido_mbps"):
            continue
        txt.append(k)
        txt.append(f"{'':6}" + "".join(f"{str(c) + '%':>16}" for c in cargas))
        for cfg in configs:
            cel = []
            for c in cargas:
                x = idx.get((cfg, c, k))
                cel.append("—" if not x or not x["n"] else f"{x['media']:.3g}" if x["ic95"] != x["ic95"]
                           else f"{x['media']:.3g} ± {x['ic95']:.2g}")
            txt.append(f"{cfg:6}" + "".join(f"{v:>16}" for v in cel))
        txt.append("")
    return txt


def resumo(base: Path) -> None:
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        runs = {}
        for f in sorted(d.glob("*/metricas.json")):
            j = json.loads(f.read_text())
            runs.setdefault(j["variante"], []).append(j)
        if not runs:
            continue
        chaves = []
        for rs in runs.values():
            for r in rs:
                for k, v in r["metricas"].items():
                    if k not in chaves and isinstance(v, (int, float)):
                        chaves.append(k)
        linhas = []
        for var, rs in runs.items():
            for k in chaves:
                vals = [r["metricas"].get(k) for r in rs]
                vals = [float(v) for v in vals if isinstance(v, (int, float))]
                m, ic, n = media_ic(vals)
                linhas.append({"variante": var, "config": rs[0]["config"], "metrica": k,
                               "media": m, "ic95": ic, "n": n, "valores": ";".join(f"{v:.4g}" for v in vals)})
        with open(d / "resumo.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(linhas[0]))
            w.writeheader()
            w.writerows(linhas)
        runs = dict(sorted(runs.items(), key=lambda kv: _ordem(kv[0])))
        linhas.sort(key=lambda x: _ordem(x["variante"]))
        variantes = list(runs)
        larg = max(len(k) for k in chaves) + 2
        col = max(16, max(len(v) for v in variantes) + 2)
        txt = [f"{NUMERO.get(d.name, '')} {d.name}: média ± IC 95 % ({len(next(iter(runs.values())))} execuções por variante)", "",
               " " * larg + "".join(f"{v:>{col}}" for v in variantes)]
        idx = {(x["variante"], x["metrica"]): x for x in linhas}
        for k in chaves:
            cel = []
            for v in variantes:
                x = idx.get((v, k))
                if not x or x["n"] == 0:
                    cel.append("—")
                elif x["ic95"] != x["ic95"]:
                    cel.append(f"{x['media']:.3g}")
                else:
                    cel.append(f"{x['media']:.3g} ± {x['ic95']:.2g}")
            txt.append(f"{k:<{larg}}" + "".join(f"{c:>{col}}" for c in cel))
        if d.name == "carga":
            txt = _texto_carga(d.name, linhas, chaves)
        (d / "resumo.txt").write_text("\n".join(txt) + "\n")
        print("\n".join(txt) + "\n")


# ================================================================== principal
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", default=",".join(EXPERIENCIAS), help="experiências, separadas por vírgulas")
    ap.add_argument("--rep", type=int, default=5)
    ap.add_argument("--duracao", type=int, default=60)
    ap.add_argument("--cargas", default="50,70,90,100,110,120", help="carga oferecida, %% do gargalo")
    ap.add_argument("--config", default="", help="restringe as configurações (p. ex. C0,C3)")
    ap.add_argument("--resumo", type=Path, help="só refaz o resumo de uma pasta de resultados")
    a = ap.parse_args()
    if a.resumo:
        resumo(a.resumo)
        return 0
    nomes = [x.strip() for x in a.exp.split(",") if x.strip()]
    for n in nomes:
        if n not in EXPERIENCIAS:
            ap.error(f"experiência desconhecida: {n} ({', '.join(EXPERIENCIAS)})")
    if a.duracao < 50 and any(n in ("dinamico", "acesso", "a1", "a2", "equidade") for n in nomes):
        ap.error("dinamico, acesso, a1, a2 e equidade têm uma linha temporal fixa: --duracao tem de ser >= 50")
    so = {c.strip().upper() for c in a.config.split(",") if c.strip()}
    amb = Ambiente()
    os.environ["QOSI_EVENTOS_ECRA"] = "0"
    base = RAIZ / "resultados" / f"exp-{datetime.now():%Y%m%d-%H%M%S}"
    plano = []
    for n in nomes:
        e = EXPERIENCIAS[n](amb, a.duracao, a)
        plano += [(e, v) for v in e.variantes() if not so or v[1] in so]
    total = len(plano) * a.rep
    print(f"{total} execuções de {a.duracao} s (~{total * (a.duracao + 20) / 60:.0f} min); resultados em {base}",
          flush=True)
    k = 0
    try:
        for e, (rot, config, par) in plano:
            for r in range(1, a.rep + 1):
                k += 1
                d = base / e.nome / f"{rot.replace('%', 'pct').replace('+', '_')}_r{r}"
                d.mkdir(parents=True)
                print(f"[{k}/{total}] {e.nome} {rot} execução {r}", flush=True)
                try:
                    amb.montar(config, d)
                    m = e.correr(config, par, d)
                    erro = None
                except Exception as x:  # noqa: BLE001
                    m, erro = {}, f"{type(x).__name__}: {x}"
                    print(f"    erro: {erro}", flush=True)
                finally:
                    try:
                        amb.desmontar(d)
                    except Exception as x:  # noqa: BLE001
                        print(f"    erro a desmontar: {type(x).__name__}: {x}", flush=True)
                (d / "metricas.json").write_text(json.dumps(
                    {"experiencia": e.nome, "variante": rot, "config": config, "parametros": par,
                     "repeticao": r, "duracao_s": a.duracao, "erro": erro, "metricas": m},
                    indent=2, default=str))
    finally:
        amb.final()
    resumo(base)
    subprocess.run(["/usr/bin/python3", str(Path(__file__).with_name("experiencias_graficos.py")), str(base)])
    print(f"resultados em {base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
