#!/usr/bin/env python3
"""
Dados SIMULADOS para desenvolver e experimentar o painel sem a VM.

Serve as mesmas rotas que o exportador (:9101/metrics) e o controlador
(:9102/metrics e /estado) e escreve eventos num ficheiro à parte
(/tmp/qosi-sim/eventos.jsonl, nunca no /tmp/qosi verdadeiro). As métricas levam
`qosi_simulado 1`, e o painel mostra um aviso enquanto o vê.

Repete um guião de 120 s: tráfego normal das 4 classes, o controlador a subir o
bulk quando há folga, um flood A1 (a firewall vê-o primeiro, depois o ovs-sn
bloqueia-o), um cliente comprometido (A2, meter de 1 Mbit/s) e sessões.

    python3 monitor/simulador.py
    QOSI_RUN=/tmp/qosi-sim streamlit run monitor/painel.py     # (ou: make painel-sim)
"""

import argparse
import json
import os
import random
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DIR = Path(os.environ.get("QOSI_RUN", "/tmp/qosi-sim"))
if DIR.resolve() == Path("/tmp/qosi"):
    sys.exit("o simulador não escreve em /tmp/qosi (é dos dados verdadeiros)")
os.environ["QOSI_RUN"] = str(DIR)
os.environ.setdefault("QOSI_EVENTOS_ECRA", "0")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "topologias"))
import eventos  # noqa: E402

CICLO = 120
BASE = {"ef": 1.0, "af4": 5.0, "be": 2.0, "le": 0.5, "bulk": 3.0}
PKT = {"ef": 214, "af4": 1400, "be": 1300, "le": 1450}      # bytes por pacote (aprox.)
CLIENTES = {"cli-voip": 11, "cli-video": 12, "cli-web": 13, "cli-bulk1": 21, "cli-bulk2": 22, "cli-bulk3": 23}


class Sim:
    def __init__(self):
        self.t0 = time.time()
        self.c = {}           # contadores acumulados
        self.g = {}           # gauges
        self.p = dict(BASE)   # parâmetros do controlador
        self.fase = None
        self.bloqueios, self.limitados = {}, {}
        self.contagem = {"alteracoes": 0, "A1": 0, "A2": 0}
        self.sessoes = {}
        self.trinco = threading.Lock()
        for cli in CLIENTES:
            self._login(cli)

    def add(self, chave, v):
        self.c[chave] = self.c.get(chave, 0) + v

    def _login(self, cli):
        u = cli.removeprefix("cli-")
        ip = f"10.0.0.{CLIENTES[cli]}"
        self.sessoes[u] = {"utilizador": u, "ip": ip, "mac": f"00:00:00:aa:00:{CLIENTES[cli]:02x}",
                           "inicio": time.time(), "restante_s": 900}
        eventos.registar("sessoes", "sessao_iniciada", f"{u} iniciou sessão em {ip}", utilizador=u, ip=ip)

    def _qos(self, par, novo, motivo):
        antes = self.p[par]
        if antes == novo:
            return
        self.p[par] = novo
        self.contagem["alteracoes"] += 1
        nomes = {"ef": "EF (VoIP)", "af4": "AF4 (vídeo)", "be": "BE (web)", "le": "LE", "bulk": "bulk por cliente"}
        eventos.registar("controlador", "qos", f"{nomes[par]}: {antes:g} → {novo:g} Mbit/s ({motivo})",
                         parametro=par, antes=antes, depois=novo, motivo=motivo)

    def passo(self, dt):
        s = (time.time() - self.t0) % CICLO
        r = lambda x: x * random.uniform(0.93, 1.07)  # noqa: E731
        # ---- guião
        flood_a1 = 30 <= s < 45
        flood_a2 = 65 <= s < 95
        if 10 <= s < 25 and self.p["bulk"] < 5 and int(s) % 3 == 0 and self.fase != int(s):
            self._qos("bulk", self.p["bulk"] + 1, "há folga e poucos clientes bulk ativos")
        if 50 <= s < 51 and self.p["bulk"] > BASE["bulk"]:
            self._qos("bulk", BASE["bulk"], "as classes prioritárias pedem mais")
        if 100 <= s < 101 and self.p["ef"] == BASE["ef"]:
            self._qos("ef", 1.25, "o policer descarta VoIP há 2 s")
        if s < 1 and self.p["ef"] != BASE["ef"]:
            self._qos("ef", BASE["ef"], "uso abaixo de metade durante 10 s")
        if 110 <= s < 111 and "bulk3" in self.sessoes:
            ss = self.sessoes.pop("bulk3")
            eventos.registar("sessoes", "sessao_terminada", f"sessão de bulk3 ({ss['ip']}) terminou: logout",
                             utilizador="bulk3", ip=ss["ip"], motivo="logout")
            eventos.registar("sessoes", "login_falhado", "login falhado de 'bulk3' em 10.0.0.23",
                             utilizador="bulk3", ip="10.0.0.23", bloqueado=False)
        if s < 1 and "bulk3" not in self.sessoes:
            self._login("cli-bulk3")
        self.fase = int(s)
        # ---- tráfego por classe (Mbit/s oferecidos ao policer)
        voip = 1.4 if 100 <= s < 110 else 0.9
        # o bulk (TCP) ocupa a folga e passa um pouco acima dela: o excesso é descartado
        livre = 9.5 - min(voip, self.p["ef"]) - 4.0 - 1.6
        ofer = {"ef": voip, "af4": 4.0, "be": 1.6, "le": max(livre, self.p["le"]) * 1.04}
        passa = {"ef": min(voip, self.p["ef"]), "af4": ofer["af4"], "be": ofer["be"],
                 "le": min(ofer["le"], 3 * self.p["bulk"])}
        sai = dict(passa, le=min(passa["le"], max(livre, self.p["le"])))
        for c in ("ef", "af4", "be", "le"):
            pps_ofer = ofer[c] * 1e6 / 8 / PKT[c]
            pps_passa = passa[c] * 1e6 / 8 / PKT[c]
            pps_sai = r(sai[c]) * 1e6 / 8 / PKT[c]
            self.add(("sc_bytes", c), pps_sai * PKT[c] * dt)
            self.add(("sc_pkts", c), pps_sai * dt)
            self.add(("sc_drop", c), max(0, pps_passa - pps_sai) * dt)
            self.g[("sc_fila", c)] = (r(3000) if c == "ef" else r(40000)) if pps_passa > pps_sai else r(1500)
            regra = {"ef": "ef", "af4": "af41", "be": None, "le": "le_cli_bulk1"}[c]
            if regra == "le_cli_bulk1":
                for k in (1, 2, 3):
                    self.add(("po_pk", f"le_cli_bulk{k}"), pps_ofer / 3 * dt)
                    self.add(("po_dr", f"le_cli_bulk{k}"), (pps_ofer - pps_passa) / 3 * dt)
            elif regra:
                self.add(("po_pk", regra), pps_ofer * dt)
                self.add(("po_dr", regra), (pps_ofer - pps_passa) * dt)
            self.add(("cl_pk", {"ef": "desc_ef", "af4": "desc_af41", "be": "desc_web", "le": "desc_le"}[c]),
                     pps_ofer * dt)
        self.add(("po_pk", "af41_excesso_af42"), r(15) * dt)
        total_ofer = sum(o * 1e6 / 8 / PKT[c] for c, o in ofer.items())
        total_sc = sum(sai[c] * 1e6 / 8 / PKT[c] for c in sai)
        asc = total_ofer * 0.45  # ACKs e pedidos dos clientes
        # ---- A1: a firewall vê primeiro (bloqueados), 2 s depois o ovs-sn deita fora
        a1_pps = r(8000) if flood_a1 else 0
        bloq = flood_a1 and s >= 32
        if bloq and "10.1.9.66" not in self.bloqueios:
            self.bloqueios["10.1.9.66"] = {"desde": time.time(), "detetor": "sflow", "pps": 8000}
            self.contagem["A1"] += 1
            eventos.registar("controlador", "a1_bloqueio",
                             "A1: 10.1.9.66 bloqueado no ovs-sn, à entrada da cadeia (sFlow ~8 000 pps; "
                             "firewall: suspeito; detetado primeiro por firewall e sflow)",
                             ip="10.1.9.66", detetor="firewall e sflow", pps=8000)
        if not flood_a1 and s >= 55 and self.bloqueios:
            ip, info = self.bloqueios.popitem()
            eventos.registar("controlador", "a1_fim",
                             f"A1: bloqueio de {ip} saiu (10 s sem pacotes; durou {time.time() - info['desde']:.0f} s)",
                             ip=ip)
        self.add(("ovs", "r2", "drop"), (a1_pps if bloq else 0) * dt)
        self.add(("ovs", "r2", "encaminha"), (total_ofer + (0 if bloq else a1_pps)) * dt)
        self.add(("fw", "bloqueados"), ((0 if bloq else a1_pps) + r(3)) * dt)
        self.add(("fw", "estabelecidas"), (total_ofer + asc) * dt)
        self.add(("fw", "novas_clientes"), r(4) * dt)
        self.add(("fw", "portal"), r(0.5) * dt)
        self.add(("fw", "sem_sessao"), (r(2) if 110 <= s < 120 else 0) * dt)
        self.add(("fw", "invalidos"), r(0.2) * dt)
        # ---- A2: cli-bulk2 a inundar para fora
        a2 = flood_a2 and s >= 67
        if a2 and "cli-bulk2" not in self.limitados:
            self.limitados["cli-bulk2"] = {"desde": time.time(), "modo": "limitar", "detetor": "contadores",
                                           "utilizador": "bulk2"}
            self.contagem["A2"] += 1
            eventos.registar("controlador", "a2_limite",
                             "A2: cli-bulk2 (10.0.0.22, utilizador bulk2) a enviar 9.6 Mbit/s / 3200 pps "
                             "para 10.1.3.10 (UDP), quase sem resposta (0% dos pacotes de volta): limitado a "
                             "1 Mbit/s no sw-acesso durante 30 s (detetado primeiro por contadores)",
                             cliente="cli-bulk2", ip="10.0.0.22", modo="limitar", detetor="contadores")
        if s >= 97 and self.limitados:
            cli, _ = self.limitados.popitem()
            eventos.registar("controlador", "a2_fim",
                             f"A2: {cli} sai da limitação ao fim de 30 s; se o flood continuar, volta a ser apanhado",
                             cliente=cli)
        if a2:
            self.add(("meter_in", "cli-bulk2"), r(3200) * dt)
            self.add(("meter_dr", "cli-bulk2"), r(3110) * dt)
        a2_up = (r(3200) - r(3110)) if a2 else 0
        # ---- pacotes que saem de cada VNF (os dois sentidos)
        self.add(("vnf_tx", "fw"), (total_ofer + asc + a2_up) * dt)
        self.add(("vnf_tx", "cl"), (total_ofer + asc + a2_up) * dt)
        self.add(("vnf_tx", "po"), sum(passa[c] * 1e6 / 8 / PKT[c] for c in passa) * dt)
        self.add(("vnf_tx", "sc"), total_sc * dt)
        self.add(("garg_pk",), total_sc * dt)
        self.add(("garg_bytes",), sum(sai.values()) * 1e6 / 8 * dt)
        self.add(("garg_drop",), 0)
        self.g["garg_fila"] = r(1200)
        self.taxas = {c: round(sai[c], 3) for c in sai}

    def metricas(self) -> str:
        L = ["# simulador do painel: dados que não vêm da rede", "qosi_simulado 1"]
        c = self.c
        for (k, *rest), v in sorted(c.items(), key=str):
            v = int(v)
            if k == "fw":
                L.append(f'qosi_fw_pacotes_total{{contador="{rest[0]}"}} {v}')
            elif k == "cl_pk":
                L.append(f'qosi_regra_pacotes_total{{vnf="cl",regra="{rest[0]}"}} {v}')
                L.append(f'qosi_regra_descartes_total{{vnf="cl",regra="{rest[0]}"}} 0')
            elif k == "po_pk":
                L.append(f'qosi_regra_pacotes_total{{vnf="po",regra="{rest[0]}"}} {v}')
            elif k == "po_dr":
                L.append(f'qosi_regra_descartes_total{{vnf="po",regra="{rest[0]}"}} {v}')
            elif k == "sc_bytes":
                L.append(f'qosi_sc_bytes_total{{classe="{rest[0]}"}} {v}')
            elif k == "sc_pkts":
                L.append(f'qosi_sc_pacotes_total{{classe="{rest[0]}"}} {v}')
            elif k == "sc_drop":
                L.append(f'qosi_sc_descartes_total{{classe="{rest[0]}"}} {v}')
            elif k == "vnf_tx":
                L.append(f'qosi_vnf_pacotes_total{{vnf="{rest[0]}",interface="eth1",sentido="tx"}} {v}')
            elif k == "ovs":
                L.append(f'qosi_ovs_pacotes_total{{entrada="{rest[0]}",acao="{rest[1]}"}} {v}')
            elif k == "meter_in":
                L.append(f'qosi_a2_meter_pacotes_total{{cliente="{rest[0]}"}} {v}')
            elif k == "meter_dr":
                L.append(f'qosi_a2_meter_descartes_total{{cliente="{rest[0]}"}} {v}')
            elif k == "garg_pk":
                L.append(f'qosi_gargalo_pacotes_total{{sentido="descendente"}} {v}')
            elif k == "garg_bytes":
                L.append(f'qosi_gargalo_bytes_total{{sentido="descendente"}} {v}')
            elif k == "garg_drop":
                L.append(f'qosi_gargalo_descartes_total{{sentido="descendente"}} {v}')
        for key, v in self.g.items():
            if isinstance(key, tuple) and key[0] == "sc_fila":
                L.append(f'qosi_sc_fila_bytes{{classe="{key[1]}"}} {int(v)}')
        L.append(f'qosi_gargalo_fila_bytes{{sentido="descendente"}} {int(self.g.get("garg_fila", 0))}')
        L.append(f"qosi_fw_sessoes_ativas {len(self.sessoes)}")
        L.append(f"qosi_fw_suspeitos {len(self.bloqueios)}")
        return "\n".join(L) + "\n"

    def estado(self) -> dict:
        return {"simulado": True, "t": round(time.time(), 3), "hora": time.strftime("%H:%M:%S"),
                "qos_ativo": True, "parametros": dict(self.p), "base": dict(BASE),
                "taxas_mbps": getattr(self, "taxas", {}), "folga_mbps": 0.0, "bulk_ativos": 3,
                "bloqueios": self.bloqueios, "limitados": self.limitados,
                "sessoes": list(self.sessoes.values()), "contagem": self.contagem}


def servir(sim: Sim, porta: int, rotas: dict):
    class Pedido(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            f = rotas.get(self.path.split("?")[0].rstrip("/"))
            if not f:
                self.send_error(404)
                return
            with sim.trinco:
                corpo, tipo = f()
            corpo = corpo.encode()
            self.send_response(200)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)

    srv = ThreadingHTTPServer(("127.0.0.1", porta), Pedido)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def main():
    ap = argparse.ArgumentParser(description="dados simulados para o painel")
    ap.add_argument("--porta-exportador", type=int, default=9101)
    ap.add_argument("--porta-controlador", type=int, default=9102)
    a = ap.parse_args()
    sim = Sim()
    txt = lambda: (sim.metricas(), "text/plain; version=0.0.4")  # noqa: E731
    servir(sim, a.porta_exportador, {"/metrics": txt, "": txt})
    servir(sim, a.porta_controlador,
           {"/estado": lambda: (json.dumps(sim.estado(), ensure_ascii=False, default=list), "application/json"),
            "/metrics": lambda: ("qosi_simulado 1\n", "text/plain")})
    print(f"SIMULADOR: :{a.porta_exportador}/metrics, :{a.porta_controlador}/estado, eventos em {eventos.FICHEIRO}")
    while True:
        with sim.trinco:
            sim.passo(0.5)
        time.sleep(0.5)


if __name__ == "__main__":
    main()
