#!/usr/bin/env python3
"""
Teste funcional do controlador (C3), com tráfego real na topologia.

Põe a cadeia em modo C3 (VNFs ligadas, firewall com sessões, portal no r2),
arranca o controlador neste processo, inicia sessão em todos os clientes e verifica:

  sflow  o OVS manda amostras sFlow das duas bridges e o coletor recebe-as;
  bulk   um cliente bulk sozinho passa dos 3 Mbit/s da C2 (o controlador sobe o
         limite com a ligação livre) e o limite desce logo que entra vídeo, que
         continua a receber o que pede;
  ef     VoIP acima do contrato de 1 Mbit/s: o controlador sobe o EF em poucos segundos,
         mesmo que o AF4 tenha ficado acima do contrato no teste anterior (o AF4 cede-lhe
         a garantia), e as perdas caem;
  a1     flood externo (hping3 --flood): bloqueado no ovs-sn em poucos segundos,
         VoIP protegido; a regra sai sozinha quando o ataque pára;
  a1lento  origem bloqueada a ~700 pacotes/s (abaixo do limiar do sFlow): apanhada
         pelo detetor exato da firewall;
  a2     cliente com sessão a fazer flood para fora: limitado a 1 Mbit/s por um
         meter no sw-acesso; a fila do gargalo ascendente esvazia;
  fim    ao desligar, as regras temporárias saem e os parâmetros voltam aos da C2.

    sudo /opt/core/venv/bin/python testes/controlador.py
    sudo /opt/core/venv/bin/python testes/controlador.py --so a1,a2
"""

import os

os.environ.setdefault("GRPC_VERBOSITY", "ERROR")  # sem avisos GOAWAY/ping_timeout do gRPC

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
for d in ("topologias", "testes", "acesso", "controlador"):
    sys.path.insert(0, str(RAIZ / d))

from core.api.grpc import client  # noqa: E402

import controlador as C  # noqa: E402
import eventos  # noqa: E402
import topologia as topo  # noqa: E402
import trafego  # noqa: E402
from ovs import COOKIE_A1, COOKIE_A2  # noqa: E402

TMP = Path("/tmp/qosi_controlador")
IP = {**trafego.IP, "atacante": "10.1.9.66", **{c: f"10.0.0.{h}" for c, h in topo.CLIENTES.items()}}


def sh(c: str) -> str:
    return subprocess.run(c, shell=True, text=True, capture_output=True).stdout


class Teste:
    def __init__(self, core, ctl):
        self.core, self.ctl = core, ctl
        self.nos = trafego.Nos(core)
        self.res = []

    def ok(self, nome, cond, info=""):
        self.res.append((nome, bool(cond), info))
        print(f"  [{'OK' if cond else 'FALHOU':^6}] {nome}" + (f"  ({info})" if info else ""), flush=True)

    def eventos(self, desde, tipo=None):
        return [e for e in eventos.ler(desde, "controlador") if tipo is None or e["tipo"] == tipo]

    def iperf_mbps(self, f: Path, desde_s: float = 0) -> float:
        """Débito médio recebido nos intervalos a partir de `desde_s` (JSON do iperf3)."""
        j = json.loads(f.read_text())
        ints = [i["sum"] for i in j["intervals"] if i["sum"]["start"] >= desde_s]
        return sum(i["bits_per_second"] for i in ints) / len(ints) / 1e6 if ints else 0.0

    # ------------------------------------------------------------------ sFlow
    def sflow(self):
        antes = self.ctl.coletor.datagramas
        time.sleep(3)
        cfg = [sh(f"ovs-vsctl get bridge {b.nome} sflow").strip() for b in (self.ctl.sn, self.ctl.ac)]
        self.ok("sFlow ligado no ovs-sn e no sw-acesso, coletor a receber",
                all(c and c != "[]" for c in cfg) and self.ctl.coletor.datagramas > antes,
                f"{self.ctl.coletor.datagramas - antes} datagramas em 3 s")

    # ------------------------------------------------------------------ QoS
    def bulk(self):
        t0 = time.time()
        self.nos.fundo("cli-bulk1", f"iperf3 -c {IP['srv-web']} -p 5202 -R -P 2 -t 40 -J > {TMP}/bulk.json")
        time.sleep(22)
        limite = self.ctl.politica.p.bulk
        self.nos.fundo("cli-video", f"iperf3 -c {IP['srv-video']} -p 5201 -R -b 4M -t 14 -J > {TMP}/video.json")
        t_video = time.time()
        time.sleep(16)
        self.nos.matar("cli-bulk1", "iperf3")
        time.sleep(1)
        sobe = [e for e in self.eventos(t0, "qos") if e.get("parametro") == "bulk" and e["depois"] > e["antes"]]
        desce = [e for e in self.eventos(t_video, "qos") if e.get("parametro") == "bulk" and e["depois"] < e["antes"]]
        j = json.loads((TMP / "bulk.json").read_text()) if (TMP / "bulk.json").exists() else {}
        ints = [i["sum"] for i in j.get("intervals", [])]
        so = [i["bits_per_second"] / 1e6 for i in ints if 12 <= i["start"] < 21]
        mbps_so = sum(so) / len(so) if so else 0.0
        self.ok("bulk sozinho: o controlador sobe o limite por cliente acima dos 3 Mbit/s",
                sobe and limite >= 6.0, f"limite {limite:g} Mbit/s; {len(sobe)} subidas")
        self.ok("bulk sozinho: o cliente passa a usar a ligação livre (> 5 Mbit/s; na C2 fica em ~2,8)",
                mbps_so > 5.0, f"{mbps_so:.2f} Mbit/s")
        atraso = (desce[0]["t"] - t_video) if desce else None
        # com 1 cliente bulk e 4 Mbit/s de vídeo a folga é ~5,5: o limite fica em ~5
        self.ok("entra vídeo: o limite do bulk desce em poucos segundos",
                desce and atraso < 4 and self.ctl.politica.p.bulk <= 5.5,
                f"desceu {atraso:.1f} s depois, para {desce[-1]['depois']:g} Mbit/s" if desce else "não desceu")
        try:
            v = self.iperf_mbps(TMP / "video.json", 2)
        except (ValueError, KeyError, FileNotFoundError, ZeroDivisionError):
            v = 0.0
        self.ok("o vídeo recebe o que pede com o bulk a correr (>= 3,5 de 4 Mbit/s)", v >= 3.5, f"{v:.2f} Mbit/s")

    def ef(self):
        """irtt a cada 1 ms com 172 B: acima do contrato de 1 Mbit/s (até ~1,7 Mbit/s com os
        cabeçalhos; na VM o irtt não chega sempre a 1 pacote por ms, por isso o EF só tem de
        subir até as perdas pararem, não até um valor fixo)."""
        t0 = time.time()
        af4_antes = self.ctl.politica.p.af4
        f = TMP / "ef.json"
        self.nos.cmd("cli-voip", f"irtt client -i 1ms -l 172 -d 16s -q -o {f} {IP['srv-voip']}:2112")
        rts = json.loads(f.read_text())["round_trips"]
        inicio = rts[0]["timestamps"]["client"]["send"]["wall"] / 1e9

        def perdas(a, b):
            sel = [r for r in rts if a <= r["timestamps"]["client"]["send"]["wall"] / 1e9 - inicio < b]
            return 100 * sum(r["lost"] != "false" for r in sel) / len(sel) if sel else 100
        p_ini, p_fim = perdas(0, 3), perdas(11, 16)
        ev = self.eventos(t0, "qos")
        subidas = [e for e in ev if e.get("parametro") == "ef" and e["depois"] > e["antes"]]
        cedeu = [e for e in ev if e.get("parametro") == "af4" and "cede ao EF" in e.get("motivo", "")]
        atraso = subidas[0]["t"] - inicio if subidas else None
        p = self.ctl.politica.p
        info = (f"1.ª subida {atraso:.1f} s depois de começar, EF {p.ef:g} Mbit/s; AF4 {af4_antes:g}"
                + (f" → {cedeu[-1]['depois']:g} (cedeu ao EF)" if cedeu else " (não precisou de ceder)")
                if subidas else f"não subiu (EF {p.ef:g}, AF4 {p.af4:g})")
        self.ok("VoIP acima do contrato: o controlador sobe o EF em poucos segundos",
                subidas and p.ef > 1.0 and atraso < 5, info)
        self.ok("… e as perdas de VoIP caem", p_fim < p_ini / 3 and p_fim < 5,
                f"perdas nos primeiros 3 s {p_ini:.0f}%, nos últimos 5 s {p_fim:.1f}%")

    # ------------------------------------------------------------------ floods
    def a1(self):
        t0 = time.time()
        self.nos.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d 14s -q -o {TMP}/voip_a1.json {IP['srv-voip']}:2112")
        time.sleep(2)
        t_ataque = time.time()
        self.nos.fundo("atacante", f"timeout 8 hping3 --udp -p 9999 --flood {IP['cli-web']}")
        time.sleep(5)
        bloq = self.eventos(t_ataque, "a1_bloqueio")
        regra = [r for r in self.ctl.sn.regras(COOKIE_A1) if r.get("nw_src") == IP["atacante"]]
        self.ok("A1: flood externo bloqueado no ovs-sn",
                bloq and regra, f"{bloq[0]['t'] - t_ataque:.1f} s depois de começar, detetado por "
                                f"{bloq[0]['detetor']}" if bloq else "sem bloqueio")
        time.sleep(9)
        try:
            j = json.loads((TMP / "voip_a1.json").read_text())
            owd = sorted(r["delay"]["receive"] / 1e6 for r in j["round_trips"] if r["lost"] == "false")
            p95 = owd[int(0.95 * (len(owd) - 1))]
            perdas = j["stats"]["downstream_loss_percent"]
        except (ValueError, KeyError, FileNotFoundError, IndexError):
            p95, perdas = float("nan"), float("nan")
        self.ok("A1: VoIP protegido durante o ataque (p95 < 30 ms, perdas < 2%)",
                p95 < 30 and perdas < 2, f"p95 {p95:.1f} ms, perdas {perdas:.1f}%")
        # espera também pelo evento: o controlador só dá pela regra expirada no ciclo seguinte (1 s)
        fim = time.time() + 15
        while time.time() < fim and (self.ctl.sn.regras(COOKIE_A1) or not self.eventos(t0, "a1_fim")):
            time.sleep(1)
        self.ok("A1: o bloqueio sai sozinho quando o ataque pára (idle_timeout)",
                not self.ctl.sn.regras(COOKIE_A1) and self.eventos(t0, "a1_fim"))

    def a1lento(self):
        t0 = time.time()
        self.nos.fundo("atacante", f"timeout 10 hping3 --udp -p 9999 -i u1400 {IP['cli-web']}")
        time.sleep(8)
        bloq = self.eventos(t0, "a1_bloqueio")
        self.ok("A1 lento (~700 pps, abaixo do limiar do sFlow): apanhado pela firewall",
                bloq and "firewall" in bloq[0]["detetor"], bloq[0]["msg"] if bloq else "sem bloqueio")
        fim = time.time() + 20
        while time.time() < fim and self.ctl.sn.regras(COOKIE_A1):
            time.sleep(1)

    def a2(self):
        t0 = time.time()
        dev_asc = topo.gargalo_devs()[1]
        self.nos.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d 16s -q -o {TMP}/voip_a2.json {IP['srv-voip']}:2112")
        time.sleep(1)
        self.nos.fundo("cli-bulk3", f"timeout 12 hping3 --udp -p 9999 -d 1200 --flood {IP['srv-web']}")
        time.sleep(6)
        lim = self.eventos(t0, "a2_limite")
        regra = [r for r in self.ctl.ac.regras(COOKIE_A2) if r.get("in_port") == str(self.ctl.of_cli["cli-bulk3"])]
        self.ok("A2: cliente comprometido limitado a 1 Mbit/s no sw-acesso (meter)",
                lim and regra and "meter" in regra[0]["texto"],
                f"{lim[0]['t'] - t0 - 1:.1f} s depois de começar; {lim[0]['msg']}" if lim else "sem limite")
        self.ok("A2: o evento identifica o utilizador da sessão", lim and "utilizador bulk3" in lim[0]["msg"],
                lim[0]["msg"] if lim else "")
        bands = sh(f"ovs-ofctl -O OpenFlow13 meter-stats {self.ctl.ac.nome}")
        m = re.findall(r"packet_count:(\d+)", bands)
        backlog = []
        for _ in range(5):
            out = sh(f"tc -s -j qdisc show dev {dev_asc}")
            for q in json.loads(out or "[]"):
                if q.get("parent") == "1:1":
                    backlog.append(q.get("backlog", 0))
            time.sleep(0.4)
        fila_ms = max(backlog, default=0) * 8 / (topo.GARGALO_KBIT * 1000) * 1000
        self.ok("A2: o meter descarta o excesso e a fila do gargalo ascendente fica curta (< 20 ms)",
                m and int(m[-1]) > 0 and fila_ms < 20, f"descartes no meter {m[-1] if m else '?'}, fila {fila_ms:.1f} ms")
        time.sleep(10)
        try:
            j = json.loads((TMP / "voip_a2.json").read_text())
            up = sorted(r["delay"]["send"] / 1e6 for r in j["round_trips"][-200:] if r["lost"] == "false")
            p95 = up[int(0.95 * (len(up) - 1))]
        except (ValueError, KeyError, FileNotFoundError, IndexError):
            p95 = float("nan")
        self.ok("A2: VoIP ascendente protegido depois da mitigação (p95 < 30 ms)", p95 < 30, f"p95 {p95:.1f} ms")

    def fim(self):
        self.ctl.parar()
        self.parado = True
        p = self.ctl.atuador.ler_police(30)
        sf = [sh(f"ovs-vsctl get bridge {b.nome} sflow").strip() for b in (self.ctl.sn, self.ctl.ac)]
        self.ok("ao desligar: regras temporárias apagadas, sFlow desligado, policer como na C2",
                not self.ctl.sn.regras(COOKIE_A1) and not self.ctl.ac.regras(COOKIE_A2)
                and all(x == "[]" for x in sf) and abs(p - 3000) < 50, f"bulk {p:g} kbit/s, sflow {sf}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--so", default="sflow,bulk,ef,a1,a1lento,a2,fim")
    a = ap.parse_args()
    core = client.CoreGrpcClient()
    core.connect()
    if not topo.sessao_completa(core):
        print("A topologia não está ligada (ou ficou incompleta): corre 'make topologia'.")
        return 1
    TMP.mkdir(exist_ok=True)
    os.environ["QOSI_EVENTOS_ECRA"] = "1"
    nos = trafego.Nos(core)
    topo.configurar_gargalo("C0")
    topo.aplicar_modo(core, "cadeia", autenticacao=True)
    d = TMP / f"srv-{int(time.time())}"
    d.mkdir()
    trafego.preparar_servidores(nos, d)
    topo.iniciar_portal(core)
    ctl = C.Controlador(C.Opcoes(porta_metricas=0)).arrancar()
    t = Teste(core, ctl)
    t.parado = False
    try:
        for cli in topo.CLIENTES:
            topo.login_cliente(core, cli)
        for nome in a.so.split(","):
            print(f"a testar {nome} ...", flush=True)
            try:
                getattr(t, nome.strip())()
            except Exception as e:  # noqa: BLE001
                t.ok(f"{nome}: erro a correr o teste", False, f"{type(e).__name__}: {str(e)[:200]}")
    finally:
        if not t.parado:
            ctl.parar()
        topo.logout_clientes(core)
        topo.parar_portal(core)
        topo.aplicar_modo(core, "transparente")
    tudo = all(ok for _, ok, _ in t.res)
    print(f"\nCONTROLADOR: {'OK' if tudo else 'FALHOU'} ({sum(ok for _, ok, _ in t.res)}/{len(t.res)})")
    return 0 if tudo else 1


if __name__ == "__main__":
    sys.exit(main())
