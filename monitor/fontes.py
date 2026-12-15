"""
Fontes de dados do painel (monitor/painel.py), só com a biblioteca padrão para se
poder testar sem o Streamlit (testes/test_painel.py).

  exportador   http://<vm>:9101/metrics   contadores das VNFs, do gargalo e do OVS (Prometheus)
  controlador  http://<vm>:9102/estado    parâmetros de QoS, bloqueios A1, limites A2, sessões (JSON)
  eventos      /tmp/qosi/eventos.jsonl    eventos do controlador e do gestor de sessões
  resultados   resultados/*/resumo.csv    medições do make cenario e do make experiencias

Nada aqui é estimado: as taxas são diferenças entre duas leituras dos mesmos
contadores a dividir pelo tempo entre elas.
"""

import csv
import json
import os
import re
import time
import urllib.request
from collections import deque
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
URL_EXPORTADOR = os.environ.get("QOSI_EXPORTADOR", "http://127.0.0.1:9101/metrics")
URL_CONTROLADOR = os.environ.get("QOSI_CONTROLADOR", "http://127.0.0.1:9102/estado")
EVENTOS = Path(os.environ.get("QOSI_RUN", "/tmp/qosi")) / "eventos.jsonl"
RESULTADOS = Path(os.environ.get("QOSI_RESULTADOS", RAIZ / "resultados"))
GARGALO_KBIT = 10_000   # como em topologias/topologia.py (não se importa: precisa do CORE)

CLASSES = ["ef", "af4", "be", "le"]
VNFS_CADEIA = ["fw", "cl", "po", "sc"]
NOME_CLASSE = {"ef": "EF (VoIP)", "af4": "AF4 (vídeo)", "be": "BE (web)", "le": "LE (bulk)"}
# regra do policer -> classe do scheduler
REGRA_CLASSE = {"ef": "ef", "af41": "af4", "af41_excesso_af42": "af4",
                "le_cli_bulk1": "le", "le_cli_bulk2": "le", "le_cli_bulk3": "le"}
# contadores da firewall que acabam em drop (os outros acabam em accept)
FW_DESCARTES = {"invalidos": "estado inválido", "bloqueados": "sem autorização",
                "sem_sessao": "sem sessão", "sessao_terminada": "sessão terminada"}


# ================================================================ leitura
def http(url: str, limite: float = 3.0) -> str:
    with urllib.request.urlopen(url, timeout=limite) as r:
        return r.read().decode()


_LINHA = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)')
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def prometheus(texto: str) -> list:
    """Formato de texto do Prometheus -> [(nome, {label: valor}, número)]."""
    res = []
    for ln in texto.splitlines():
        if not ln or ln.startswith("#"):
            continue
        m = _LINHA.match(ln)
        if not m:
            continue
        try:
            v = float(m.group(3))
        except ValueError:
            continue
        res.append((m.group(1), dict(_LABEL.findall(m.group(2) or "")), v))
    return res


def soma(metricas: list, nome: str, **filtro) -> float:
    """Soma das séries `nome` cujos labels batem com `filtro` (valor None = qualquer)."""
    return sum(v for n, lab, v in metricas
               if n == nome and all(lab.get(k) == x for k, x in filtro.items()))


def por(metricas: list, nome: str, label: str, **filtro) -> dict:
    """{valor do label: soma} das séries `nome` que batem com `filtro`."""
    res = {}
    for n, lab, v in metricas:
        if n == nome and label in lab and all(lab.get(k) == x for k, x in filtro.items()):
            res[lab[label]] = res.get(lab[label], 0) + v
    return res


def existe(metricas: list, nome: str) -> bool:
    return any(n == nome for n, _, _ in metricas)


def amostra(url_exp: str = None, url_ctl: str = None) -> dict:
    """Uma leitura das duas fontes: {"t", "m" (métricas ou None), "estado" (ou None), "erros"}."""
    a = {"t": time.time(), "m": None, "estado": None, "erros": {}}
    try:
        a["m"] = prometheus(http(url_exp or URL_EXPORTADOR))
    except Exception as e:  # noqa: BLE001
        a["erros"]["exportador"] = str(e)
    try:
        a["estado"] = json.loads(http(url_ctl or URL_CONTROLADOR))
    except Exception as e:  # noqa: BLE001
        a["erros"]["controlador"] = str(e)
    return a


# ================================================================ taxas
def _taxa(depois: float, antes: float, dt: float):
    """Diferença por segundo; None se o contador recomeçou (VNF reconfigurada)."""
    d = depois - antes
    return d / dt if d >= 0 and dt > 0 else None


def cadeia(ant: dict, at: dict) -> list:
    """Nós da cadeia, pela ordem do sentido descendente, com pacotes/s e totais.

    encaminhados  pacotes que saíram do nó (nas VNFs: tx do kernel nas duas interfaces,
                  por isso conta os dois sentidos; o policer e o scheduler só veem o
                  descendente, porque o ascendente não passa por eles)
    descartados   pacotes que a própria função deitou fora (nftables, tc police, HTB,
                  fila do gargalo, regra drop do A1, meter do A2)
    detalhe       descartes por motivo (pacotes/s)
    """
    m0, m1 = (ant or {}).get("m") or [], at.get("m") or []
    dt = at["t"] - ant["t"] if ant else 0

    def no(nome, papel, rotulo, enc, desc, detalhe):
        """enc, desc: função que lê o total de umas métricas; detalhe: {motivo: função}."""
        e1, d1 = enc(m1), desc(m1)
        r = {"nome": nome, "papel": papel, "rotulo": rotulo,
             "encaminhados_total": e1, "descartados_total": d1,
             "encaminhados_pps": None, "descartados_pps": None, "detalhe": {}}
        if m0 and dt > 0:
            r["encaminhados_pps"] = _taxa(e1, enc(m0), dt)
            r["descartados_pps"] = _taxa(d1, desc(m0), dt)
            for motivo, f in detalhe.items():
                x = _taxa(f(m1), f(m0), dt)
                if x is not None:
                    r["detalhe"][motivo] = x
        return r

    vnf_tx = lambda v: lambda m: soma(m, "qosi_vnf_pacotes_total", vnf=v, sentido="tx")  # noqa: E731
    nos = [
        no("ovs-sn", "entrada da cadeia (A1: drop por origem)", "entraram na cadeia",
           lambda m: soma(m, "qosi_ovs_pacotes_total", entrada="r2", acao="encaminha"),
           lambda m: soma(m, "qosi_ovs_pacotes_total", acao="drop"),
           {"bloqueio A1": lambda m: soma(m, "qosi_ovs_pacotes_total", acao="drop")}),
        no("fw", "firewall (nftables, sessões)", "saíram da VNF", vnf_tx("fw"),
           lambda m: sum(soma(m, "qosi_fw_pacotes_total", contador=c) for c in FW_DESCARTES),
           {txt: (lambda c: lambda m: soma(m, "qosi_fw_pacotes_total", contador=c))(c)
            for c, txt in FW_DESCARTES.items()}),
        no("cl", "classifier (DSCP)", "saíram da VNF", vnf_tx("cl"),
           lambda m: soma(m, "qosi_regra_descartes_total", vnf="cl"), {}),
        no("po", "policer (token bucket)", "saíram da VNF", vnf_tx("po"),
           lambda m: soma(m, "qosi_regra_descartes_total", vnf="po"),
           {f"excesso {NOME_CLASSE[c]}": (lambda c: lambda m: sum(
               v for r, v in por(m, "qosi_regra_descartes_total", "regra", vnf="po").items()
               if REGRA_CLASSE.get(r) == c))(c) for c in ("ef", "af4", "le")}),
        no("sc", "scheduler (HTB)", "saíram da VNF", vnf_tx("sc"),
           lambda m: soma(m, "qosi_sc_descartes_total"),
           {f"fila {NOME_CLASSE[c]}": (lambda c: lambda m: soma(m, "qosi_sc_descartes_total", classe=c))(c)
            for c in CLASSES}),
        no("gargalo", f"ligação de {GARGALO_KBIT // 1000} Mbit/s (descendente)", "passaram",
           lambda m: soma(m, "qosi_gargalo_pacotes_total", sentido="descendente"),
           lambda m: soma(m, "qosi_gargalo_descartes_total", sentido="descendente"),
           {"fila cheia": lambda m: soma(m, "qosi_gargalo_descartes_total", sentido="descendente")}),
        no("sw-acesso", "clientes (A2: meter no que enviam)", "passaram no meter A2",
           lambda m: soma(m, "qosi_a2_meter_pacotes_total") - soma(m, "qosi_a2_meter_descartes_total"),
           lambda m: soma(m, "qosi_a2_meter_descartes_total"),
           {f"meter A2 {c}": (lambda c: lambda m: soma(m, "qosi_a2_meter_descartes_total", cliente=c))(c)
            for c in por(m1, "qosi_a2_meter_descartes_total", "cliente")}),
    ]
    return nos


def classes(ant: dict, at: dict) -> dict:
    """Métricas por classe entre duas leituras: {classe: {...}}.

    mbps           débito à saída do scheduler (bytes enviados pela classe HTB)
    descartes_pps  descartes no policer (excesso) + no scheduler (fila cheia)
    perdas_pct     descartes / (enviados + descartes) da classe, no policer e no scheduler
    fila_kb        ocupação da fila da classe no scheduler, no instante da leitura
    atraso_ms      atraso de fila da classe: bytes em fila / débito de saída da classe
    """
    m0, m1 = (ant or {}).get("m") or [], at.get("m") or []
    dt = at["t"] - ant["t"] if ant else 0
    res = {}
    if not m0 or dt <= 0:
        return res

    def po_desc(m, c):
        return sum(v for r, v in por(m, "qosi_regra_descartes_total", "regra", vnf="po").items()
                   if REGRA_CLASSE.get(r) == c)

    for c in CLASSES:
        b = _taxa(soma(m1, "qosi_sc_bytes_total", classe=c), soma(m0, "qosi_sc_bytes_total", classe=c), dt)
        env = _taxa(soma(m1, "qosi_sc_pacotes_total", classe=c), soma(m0, "qosi_sc_pacotes_total", classe=c), dt)
        dpo = _taxa(po_desc(m1, c), po_desc(m0, c), dt)
        dsc = _taxa(soma(m1, "qosi_sc_descartes_total", classe=c),
                    soma(m0, "qosi_sc_descartes_total", classe=c), dt)
        if None in (b, env, dpo, dsc):
            continue
        desc = dpo + dsc
        mbps = b * 8 / 1e6
        fila_kb = soma(m1, "qosi_sc_fila_bytes", classe=c) / 1000
        res[c] = {"mbps": mbps, "pps": env, "descartes_pps": desc,
                  "descartes_policer_pps": dpo, "descartes_scheduler_pps": dsc,
                  "perdas_pct": 100 * desc / (env + desc) if env + desc > 0 else 0.0,
                  "fila_kb": fila_kb,
                  # tempo para a classe escoar o que tem em fila ao débito a que está a sair
                  "atraso_ms": fila_kb * 8 / mbps if mbps > 0.05 else None}
    return res


def fila_gargalo_ms(at: dict, sentido: str = "descendente"):
    """Atraso de fila no gargalo: bytes em fila / débito da ligação (como em testes/trafego.py)."""
    m = at.get("m")
    if not m or not existe(m, "qosi_gargalo_fila_bytes"):
        return None
    return soma(m, "qosi_gargalo_fila_bytes", sentido=sentido) * 8 / (GARGALO_KBIT * 1000) * 1000


def modo_cadeia(m: list) -> bool:
    """As VNFs têm as funções ligadas? (em modo transparente o policer não tem regras)"""
    return bool(m) and existe(m, "qosi_regra_pacotes_total")


# ================================================================ eventos
TIPOS = {
    "a1_bloqueio": ("A1", "bloqueio"), "a1_fim": ("A1", "fim do bloqueio"),
    "a2_limite": ("A2", "limite"), "a2_fim": ("A2", "fim do limite"),
    "qos": ("QoS", "ajuste"),
    "sessao_iniciada": ("sessões", "login"), "sessao_terminada": ("sessões", "fim de sessão"),
    "login_falhado": ("sessões", "login falhado"), "firewall_reposta": ("sessões", "sessões repostas"),
    "ligado": ("controlador", "ligado"), "desligado": ("controlador", "desligado"),
    "erro": ("controlador", "erro"), "aviso": ("controlador", "aviso"),
}


def eventos(ficheiro: Path = None, ultimos: int = 500) -> list:
    """Os últimos eventos do ficheiro, cada um com "categoria" e "acao" (ver TIPOS)."""
    f = Path(ficheiro or EVENTOS)
    if not f.exists():
        return []
    linhas = deque(maxlen=ultimos)
    with open(f, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            linhas.append(ln)
    res = []
    for ln in linhas:
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        cat, acao = TIPOS.get(ev.get("tipo"), (ev.get("origem", "?"), ev.get("tipo", "?")))
        ev["categoria"], ev["acao"] = cat, acao
        res.append(ev)
    return res


# ================================================================ resultados
def resultados(pasta: Path = None) -> list:
    """Pastas de resultados, da mais recente para a mais antiga: [(pasta, tipo)].

    tipo "cenario"      resumo.csv do make cenario (uma linha por execução)
    tipo "experiencias" exp-<data>/<experiência>/resumo.csv do make experiencias (média, IC 95 %, n)"""
    p = Path(pasta or RESULTADOS)
    if not p.exists():
        return []
    res = []
    for d in sorted((d for d in p.iterdir() if d.is_dir()), reverse=True):
        if (d / "resumo.csv").exists():
            res.append((d, "cenario"))
        elif any((x / "resumo.csv").exists() for x in d.iterdir() if x.is_dir()):
            res.append((d, "experiencias"))
    return res


def experiencias(pasta: Path) -> list:
    """[(rótulo, pasta)] das experiências de um make experiencias; o rótulo vem da 1.ª linha
    do resumo.txt ("E2 carga: ..."), para usar a mesma numeração do relatório."""
    res = []
    for d in sorted(x for x in Path(pasta).iterdir() if (x / "resumo.csv").exists()):
        rotulo = d.name
        try:
            rotulo = (d / "resumo.txt").read_text().split(":", 1)[0].strip() or d.name
        except OSError:
            pass
        res.append((rotulo, d))
    return sorted(res, key=lambda x: (not x[0].startswith("E"), x[0]))


def carga(variante: str):
    """"C0@90%" -> 90 (variantes da experiência de carga); None nas outras."""
    _, sep, c = variante.partition("@")
    try:
        return int(c.rstrip("%")) if sep else None
    except ValueError:
        return None


def resumo_exp(pasta: Path) -> list:
    """resumo.csv de uma experiência -> [{"variante", "config", "metrica", "media", "ic95", "n"}],
    pela ordem das variantes no ficheiro (na carga, por % crescente)."""
    linhas = []
    with open(Path(pasta) / "resumo.csv", newline="") as f:
        for ln in csv.DictReader(f):
            try:
                media = float(ln["media"])
            except (KeyError, TypeError, ValueError):
                continue
            try:
                ic = float(ln.get("ic95") or "nan")
            except ValueError:
                ic = float("nan")
            linhas.append({"variante": ln["variante"], "config": ln.get("config", ""),
                           "metrica": ln["metrica"], "media": media,
                           "ic95": ic if ic == ic else None, "n": int(float(ln.get("n") or 0))})
    ordem = {}
    for ln in linhas:
        ordem.setdefault(ln["variante"], len(ordem))
    return sorted(linhas, key=lambda x: (x["config"], carga(x["variante"]) or 0, ordem[x["variante"]])
                  if carga(x["variante"]) is not None else (ordem[x["variante"]],))


def resumo(pasta: Path) -> dict:
    """resumo.csv -> {config: {métrica: média das repetições}} (NaN e vazios ignorados)."""
    soma_, n = {}, {}
    with open(Path(pasta) / "resumo.csv", newline="") as f:
        for linha in csv.DictReader(f):
            c = linha.pop("config")
            linha.pop("repeticao", None)
            for k, v in linha.items():
                try:
                    x = float(v)
                except (TypeError, ValueError):
                    continue
                if x != x:
                    continue
                soma_.setdefault(c, {}).setdefault(k, 0.0)
                soma_[c][k] += x
                n.setdefault(c, {}).setdefault(k, 0)
                n[c][k] += 1
    return {c: {k: soma_[c][k] / n[c][k] for k in soma_[c]} for c in soma_}
