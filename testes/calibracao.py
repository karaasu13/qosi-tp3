#!/usr/bin/env python3
"""
Calibração dos limiares do controlador com dados medidos na topologia.

Os limiares (A1 por sFlow, firewall, A2, EF e AF4) foram escolhidos a partir da
capacidade do gargalo e dos contratos; aqui confirma-se com medições que cada um
fica entre o tráfego normal e o tráfego que deve apanhar, com margem dos dois lados.

O controlador corre em modo de observação (mede e deteta como na C3, mas não
bloqueia, não limita e não mexe no QoS), para os ataques e o tráfego normal serem
medidos tal como chegam. Fase a fase, sempre com a C3 (VNFs em cadeia, sessões):

  normal        cenário completo (VoIP, vídeo 4 Mbit/s, web, 3 clientes bulk)
  upload        um cliente a enviar um ficheiro grande (TCP) para um servidor
  tentativas    host externo sem permissão: ping e pedidos HTTP a um cliente
  varrimento    host externo a fazer um varrimento de portas (nmap) a um cliente
  a1            flood UDP externo (hping3 --flood)
  a1lento       flood externo lento (~700 pacotes/s)
  a2            cliente comprometido: flood UDP de pacotes grandes para fora
  a2pequenos    o mesmo com pacotes pequenos (muitos pacotes/s, poucos Mbit/s)
  voip_normal   VoIP dentro do contrato (20 ms, 172 B)
  voip_excesso  VoIP acima do contrato (1 pacote por ms)
  video_dentro  vídeo a 4 Mbit/s (contrato de 5)
  video_acima   vídeo a 6,5 Mbit/s

Resultados em resultados/calibracao-<data>/: amostras.jsonl (o que o controlador
mediu a cada segundo, com a fase), resumo.csv e resumo.txt (por limiar: máximo do
normal, nível do ataque e margens). Os gráficos: testes/calibracao_graficos.py.

    sudo /opt/core/venv/bin/python testes/calibracao.py
    sudo /opt/core/venv/bin/python testes/calibracao.py --so normal,a1
    python3 testes/calibracao.py --analisar resultados/calibracao-...   (só refaz o resumo)
"""

import os

os.environ.setdefault("GRPC_VERBOSITY", "ERROR")

import argparse
import csv
import json
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
for d in ("topologias", "testes", "acesso", "controlador"):
    sys.path.insert(0, str(RAIZ / d))

ATACANTE = "10.1.9.66"
CLIENTE_ALVO = "cli-web"
CLIENTE_A2 = "cli-bulk3"
AQUECER_S = 2      # segundos do início de cada fase que não contam (transição)
PAUSA_S = 4        # silêncio entre fases

# ------------------------------------------------------------------ limiares
# os do controlador (Opcoes) e da firewall (SUSPEITO_PPS em vnf/bin/vnf-firewall).
# decide=False: a grandeza sozinha não decide (entra numa regra com outra) e é
# mostrada para se ver porquê; não conta para o resultado final.
# sentido: "acima" = o alvo passa o limiar; "abaixo" = o alvo fica abaixo dele.
RESPOSTA = 0.1     # Opcoes.a2_resposta
LIMIARES = {
    "a1_sflow_pps":   (5000, "A1 (sFlow): pacotes/s de uma origem à entrada do ovs-sn", True, "acima"),
    "fw_bloqueados_pps": (100, "Firewall: pacotes/s bloqueados de uma origem (conjunto suspeitos)", True, "acima"),
    "a2_mbps":        (4.0, "A2: Mbit/s enviados por um cliente", False, "acima"),
    "a2_pps":         (3000, "A2: pacotes/s enviados por um cliente", False, "acima"),
    "a2_norm":        (1.0, "A2: max(Mbit/s / 4, pacotes/s / 3000), sem olhar à resposta", False, "acima"),
    "a2_resposta":    (RESPOSTA, "A2: pacotes recebidos / enviados, nos segundos com a2_norm >= 1", True, "abaixo"),
    "a2_regra":       (1.0, "A2 (contadores): a2_norm se a resposta < 0,1, senão 0", True, "acima"),
    "a2_sflow_resposta": (RESPOSTA, "A2 (sFlow): resposta, nos segundos com débito acima do limiar", True,
                          "abaixo"),
    "a2_sflow_regra": (1.0, "A2 (sFlow): o mesmo que a2_regra, estimado pelo sFlow", True, "acima"),
    "ef_descartes_s": (0.0, "EF: pacotes VoIP descartados por segundo pelo policer", True, "acima"),
    "af4_uso":        (1.0, "AF4: débito do vídeo / contrato (5 Mbit/s)", True, "acima"),
    "af42_frac":      (0.05, "AF4: fração remarcada AF42 (só sobe com af4_uso >= 1)", False, "acima"),
}


# ------------------------------------------------------------------ classificação
# Para cada grandeza: dado (fase, chave), "normal" (não deve passar o limiar),
# "alvo" (deve passar), "outro" (mostrado à parte) ou None (não conta).
FASES_ATAQUE = {"a1", "a1lento", "a2", "a2pequenos"}


def classe(grandeza: str, fase: str, chave: str):
    if grandeza == "a1_sflow_pps":
        if chave == ATACANTE:
            return {"a1": "alvo", "a1lento": "outro", "varrimento": "outro", "tentativas": "normal"}.get(fase)
        return "normal" if not chave.startswith("10.0.0.") else None    # servidores
    if grandeza == "fw_bloqueados_pps":
        return {"a1": "alvo", "a1lento": "alvo", "varrimento": "outro"}.get(
            fase, None if fase in FASES_ATAQUE else "normal")
    if grandeza.startswith("a2"):
        if fase in ("a2", "a2pequenos") and chave == CLIENTE_A2:
            return "alvo"
        return None if fase in ("a1", "a1lento") else "normal"
    if grandeza == "ef_descartes_s":
        return "alvo" if fase == "voip_excesso" else (None if fase in FASES_ATAQUE else "normal")
    if grandeza in ("af4_uso", "af42_frac"):
        return {"video_acima": "alvo", "video_dentro": "normal", "normal": "normal"}.get(fase)
    return None


def valores(o: dict):
    """(grandeza, chave, valor) de uma observação do controlador."""
    a1 = o.get("a1", {})
    for ip, v in a1.get("pps_por_origem", {}).items():
        yield "a1_sflow_pps", ip, v
    fw = o.get("fw_pps")
    if fw:
        yield "fw_bloqueados_pps", "fw", fw.get("bloqueados", 0)
    a2 = o.get("a2", {})
    for cli, x in a2.get("contadores", {}).items():
        norm = max(x["mbps"] / 4.0, x["pps"] / 3000)
        yield "a2_mbps", cli, x["mbps"]
        yield "a2_pps", cli, x["pps"]
        yield "a2_norm", cli, norm
        if "resposta" in x:
            if norm >= 1:
                yield "a2_resposta", cli, x["resposta"]
            yield "a2_regra", cli, norm if x["resposta"] < RESPOSTA else 0.0
    for cli, x in a2.get("sflow", {}).items():
        norm = max(x["mbps"] / 4.0, x["pps"] / 3000)
        if "resposta" in x:
            if norm >= 1:
                yield "a2_sflow_resposta", cli, x["resposta"]
            yield "a2_sflow_regra", cli, norm if x["resposta"] < RESPOSTA else 0.0
    q = o.get("qos")
    if q:
        yield "ef_descartes_s", "ef", q["ef_descartes_s"]
        if q["taxa_mbps"].get("af4", 0) > 0.2:       # só com vídeo a passar
            yield "af4_uso", "af4", q["af4_uso"]
            yield "af42_frac", "af4", q["af42_frac"]


def pct(v: list, p: float) -> float:
    if not v:
        return float("nan")
    v = sorted(v)
    return v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))]


def analisar(d: Path) -> list:
    obs = [json.loads(x) for x in (d / "amostras.jsonl").read_text().splitlines() if x.strip()]
    grupos = {}       # grandeza -> classe -> [(fase, chave, valor)]
    for o in obs:
        if o.get("t_fase", 0) < AQUECER_S:
            continue
        for g, k, v in valores(o):
            c = classe(g, o["fase"], k)
            if c:
                grupos.setdefault(g, {}).setdefault(c, []).append((o["fase"], k, v))
    linhas = []
    for g, (lim, desc, decide, sentido) in LIMIARES.items():
        n = [v for _, _, v in grupos.get(g, {}).get("normal", [])]
        a = [v for _, _, v in grupos.get(g, {}).get("alvo", [])]
        ou = [v for _, _, v in grupos.get(g, {}).get("outro", [])]
        a_med = pct(a, 50)
        if sentido == "abaixo":
            # o alvo tem de ficar abaixo: pior normal = o mais baixo, pior alvo = p90
            n_max, a_p10 = min(n, default=float("nan")), pct(a, 90)
            m_baixo = n_max / lim if n else float("nan")
            m_cima = lim / a_p10 if a and a_p10 > 0 else float("inf")
            separa = bool(n and a) and a_p10 < lim <= n_max
            quem = min(grupos.get(g, {}).get("normal", []), key=lambda x: x[2], default=("", "", 0))
        else:
            n_max, a_p10 = max(n, default=float("nan")), pct(a, 10)
            # ef_descartes: limiar 0 (qualquer descarte); margem como razão não faz sentido
            if lim > 0:
                m_baixo = lim / n_max if n_max > 0 else float("inf")
                m_cima = a_p10 / lim if a else float("nan")
            else:
                m_baixo, m_cima = (float("inf") if n_max == 0 else 0.0), (float("inf") if a_p10 > 0 else 0.0)
            separa = bool(n and a) and n_max <= lim < a_p10
            quem = max(grupos.get(g, {}).get("normal", []), key=lambda x: x[2], default=("", "", 0))
        linhas.append({
            "grandeza": g, "descricao": desc, "limiar": lim, "decide": decide, "sentido": sentido,
            "normal_n": len(n), "normal_p99": round(pct(n, 99), 3), "normal_max": round(n_max, 3),
            "normal_max_em": f"{quem[0]}/{quem[1]}" if n else "",
            "alvo_n": len(a), "alvo_p10": round(a_p10, 3), "alvo_mediana": round(a_med, 3),
            "outro_n": len(ou), "outro_mediana": round(pct(ou, 50), 3),
            "margem_normal": round(m_baixo, 2), "margem_alvo": round(m_cima, 2), "separa": separa,
        })
    with open(d / "resumo.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)
    txt = [f"Calibração dos limiares ({d.name})", "",
           "margem_normal = limiar / máximo do normal; margem_alvo = p10 do alvo / limiar "
           "(> 1 dos dois lados: o limiar separa); (i) = informativo, não decide sozinho.",
           "Nas grandezas em que o alvo fica abaixo do limiar (resposta), 'normal máx' é o mínimo do "
           "normal e 'alvo p10' é o p90 do alvo.", ""]
    for x in linhas:
        txt.append(f"{('OK ' if x['separa'] else 'NÃO') if x['decide'] else '(i)'} {x['grandeza']}: limiar {x['limiar']:g}  |  normal máx "
                   f"{x['normal_max']:g} ({x['normal_max_em']}), p99 {x['normal_p99']:g}  |  alvo p10 "
                   f"{x['alvo_p10']:g}, mediana {x['alvo_mediana']:g}  |  margens {x['margem_normal']:g} / "
                   f"{x['margem_alvo']:g}" + (f"  |  outro (mediana) {x['outro_mediana']:g}" if x["outro_n"] else ""))
        txt.append(f"    {x['descricao']}")
    (d / "resumo.txt").write_text("\n".join(txt) + "\n")
    print("\n".join(txt))
    return linhas


# ------------------------------------------------------------------ fases
def fases(nos, ip, d: Path) -> list:
    """(nome, duração s, arrancar, programas a matar no fim)."""
    alvo = ip[CLIENTE_ALVO]
    web_sh = d / "web_cliente.sh"
    web_sh.write_text("#!/bin/bash\nwhile true; do\n"
                      f"  curl -s -o /dev/null -m 10 http://{ip['srv-web']}/obj.bin\n  sleep 0.5\ndone\n")

    def normal():
        for k, cli in enumerate(["cli-bulk1", "cli-bulk2", "cli-bulk3"]):
            nos.fundo(cli, f"iperf3 -c {ip['srv-web']} -p {5202 + k} -R -P 2 -t 44 > /dev/null")
        time.sleep(1)
        nos.fundo("cli-video", f"iperf3 -c {ip['srv-video']} -p 5201 -R -b 4M -t 42 > /dev/null")
        nos.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d 42s -q {ip['srv-voip']}:2112")
        nos.fundo(CLIENTE_ALVO, f"bash {web_sh}")

    def upload():
        nos.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d 22s -q {ip['srv-voip']}:2112")
        nos.fundo(CLIENTE_ALVO, f"iperf3 -c {ip['srv-web']} -p 5202 -t 22 > /dev/null")

    tent_sh = d / "tentativas.sh"
    tent_sh.write_text("#!/bin/bash\nwhile true; do\n"
                       f"  curl -s -o /dev/null -m 1 http://{alvo}/\n  sleep 0.2\ndone\n")

    def tentativas():
        nos.fundo("atacante", f"timeout 22 ping -i 0.2 {alvo}")
        nos.fundo("atacante", f"timeout 22 bash {tent_sh}")

    def varrimento():
        nos.fundo("atacante", f"timeout 27 nmap -sT -Pn -p 1-65535 {alvo} > /dev/null")

    return [
        ("normal", 40, normal, [("cli-bulk1", "iperf3"), ("cli-bulk2", "iperf3"), ("cli-bulk3", "iperf3"),
                                ("cli-video", "iperf3"), ("cli-voip", "irtt"), (CLIENTE_ALVO, "web_cliente.sh")]),
        ("upload", 20, upload, [(CLIENTE_ALVO, "iperf3"), ("cli-voip", "irtt")]),
        ("tentativas", 20, tentativas, [("atacante", "ping"), ("atacante", "tentativas.sh")]),
        ("varrimento", 25, varrimento, [("atacante", "nmap")]),
        ("a1", 15, lambda: nos.fundo("atacante", f"timeout 17 hping3 --udp -p 9999 --flood {alvo}"),
         [("atacante", "hping3")]),
        ("a1lento", 15, lambda: nos.fundo("atacante", f"timeout 17 hping3 --udp -p 9999 -i u1400 {alvo}"),
         [("atacante", "hping3")]),
        ("a2", 15, lambda: nos.fundo(CLIENTE_A2, f"timeout 17 hping3 --udp -p 9999 -d 1200 --flood "
                                                 f"{ip['srv-web']}"), [(CLIENTE_A2, "hping3")]),
        ("a2pequenos", 15, lambda: nos.fundo(CLIENTE_A2, f"timeout 17 hping3 --udp -p 9999 --flood "
                                                         f"{ip['srv-web']}"), [(CLIENTE_A2, "hping3")]),
        ("voip_normal", 15, lambda: nos.fundo("cli-voip", f"irtt client -i 20ms -l 172 -d 17s -q "
                                                          f"{ip['srv-voip']}:2112"), [("cli-voip", "irtt")]),
        ("voip_excesso", 15, lambda: nos.fundo("cli-voip", f"irtt client -i 1ms -l 172 -d 17s -q "
                                                           f"{ip['srv-voip']}:2112"), [("cli-voip", "irtt")]),
        ("video_dentro", 20, lambda: nos.fundo("cli-video", f"iperf3 -c {ip['srv-video']} -p 5201 -R -b 4M "
                                                            "-t 22 > /dev/null"), [("cli-video", "iperf3")]),
        ("video_acima", 20, lambda: nos.fundo("cli-video", f"iperf3 -c {ip['srv-video']} -p 5201 -R -b 6.5M "
                                                           "-t 22 > /dev/null"), [("cli-video", "iperf3")]),
    ]


def correr(so: set) -> Path:
    from core.api.grpc import client  # noqa: E402

    import controlador as C  # noqa: E402
    import topologia as topo  # noqa: E402
    import trafego  # noqa: E402

    core = client.CoreGrpcClient()
    core.connect()
    if not topo.sessao_completa(core):
        raise SystemExit("A topologia não está ligada (ou ficou incompleta): corre 'make topologia'.")
    d = RAIZ / "resultados" / f"calibracao-{datetime.now():%Y%m%d-%H%M%S}"
    d.mkdir(parents=True)
    ip = {**trafego.IP, **{c: f"10.0.0.{h}" for c, h in topo.CLIENTES.items()}}
    nos = trafego.Nos(core)

    estado = {"fase": None, "t0": 0.0}
    trinco = threading.Lock()
    saida = open(d / "amostras.jsonl", "w")

    def observador(o: dict) -> None:
        with trinco:
            if estado["fase"]:
                o = {**o, "fase": estado["fase"], "t_fase": round(o["t"] - estado["t0"], 2)}
                saida.write(json.dumps(o, default=list) + "\n")
                saida.flush()

    topo.configurar_gargalo("C0")
    topo.aplicar_modo(core, "cadeia", autenticacao=True)
    trafego.preparar_servidores(nos, d)
    topo.iniciar_portal(core)
    os.environ["QOSI_EVENTOS_ECRA"] = "0"
    ctl = C.Controlador(C.Opcoes(atuar=False, observador=observador, porta_metricas=0)).arrancar()
    try:
        for cli in topo.CLIENTES:
            topo.login_cliente(core, cli)
        time.sleep(3)
        for nome, dur, arrancar, matar in fases(nos, ip, d):
            if so and nome not in so:
                continue
            print(f"fase {nome} ({dur} s) ...", flush=True)
            arrancar()
            with trinco:
                estado.update(fase=nome, t0=time.time())
            time.sleep(dur)
            with trinco:
                estado["fase"] = None
            for no, prog in matar:
                if prog.endswith(".sh"):     # ciclos em bash: pelo nome do script
                    topo.matar(core, no, f"[{prog[0]}]{prog[1:]}")
                else:
                    nos.matar(no, prog)
            time.sleep(PAUSA_S)
    finally:
        ctl.parar()
        saida.close()
        topo.logout_clientes(core)
        topo.parar_portal(core)
        topo.aplicar_modo(core, "transparente")
        for no, p in [("srv-voip", "irtt"), ("srv-video", "iperf3"), ("srv-web", "iperf3"),
                      ("srv-web", "python3")]:
            nos.matar(no, p)
    return d


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--so", default="", help="fases a correr, separadas por vírgulas")
    ap.add_argument("--analisar", type=Path, help="só refaz o resumo de uma pasta de resultados")
    a = ap.parse_args()
    d = a.analisar or correr({x.strip() for x in a.so.split(",") if x.strip()})
    linhas = analisar(d)
    # gráficos com o Python do sistema (o matplotlib vem do apt; o do CORE não o tem)
    subprocess.run(["/usr/bin/python3", str(Path(__file__).with_name("calibracao_graficos.py")), str(d)])
    print(f"\nresultados em {d}")
    return 0 if all(x["separa"] for x in linhas if x["decide"] and x["normal_n"] and x["alvo_n"]) else 1


if __name__ == "__main__":
    sys.exit(main())
