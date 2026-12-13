"""
Painel do TP3 (Streamlit): a cadeia de VNFs ao vivo, as classes de tráfego, o
controlador e as sessões, e os resultados das experiências.

Só lê o que já existe (ver monitor/fontes.py):
  exportador   :9101/metrics   (make monitor; o make painel arranca-o se não estiver a correr)
  controlador  :9102/estado    (make controlador)
  eventos      /tmp/qosi/eventos.jsonl
  resultados   resultados/*/resumo.csv (make cenario e make experiencias)

    make painel            # na VM ou no host; abre em http://localhost:8501
    make painel-sim        # com dados simulados (monitor/simulador.py), sem a VM
"""

import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fontes as f  # noqa: E402

st.set_page_config(page_title="TP3 QoSI — painel", page_icon="📶", layout="wide")

COR = {"ef": "#d62728", "af4": "#1f77b4", "be": "#2ca02c", "le": "#9467bd"}
ESCALA_CLASSES = alt.Scale(domain=[f.NOME_CLASSE[c] for c in f.CLASSES], range=[COR[c] for c in f.CLASSES])
PARAMETROS = {"ef": "EF", "af4": "AF4", "be": "BE", "le": "LE", "bulk": "bulk/cliente"}

# ------------------------------------------------------------------ barra lateral
st.sidebar.title("TP3 QoSI")
st.sidebar.caption("Monitorização e Controlo de QoS via VNFs — Grupo 10")
pagina = st.sidebar.radio("Página", ["Cadeia ao vivo", "Classes de tráfego", "Controlador e sessões",
                                     "Resultados das experiências"])
intervalo = st.sidebar.select_slider("Atualizar a cada (s)", [1, 2, 5], value=2)
janela_min = st.sidebar.select_slider("Janela dos gráficos (min)", [1, 2, 5, 10, 15], value=5)
with st.sidebar.expander("Fontes"):
    st.code(f"exportador  {f.URL_EXPORTADOR}\ncontrolador {f.URL_CONTROLADOR}\n"
            f"eventos     {f.EVENTOS}\nresultados  {f.RESULTADOS}", language=None)
if st.sidebar.button("Limpar histórico"):
    st.session_state.pop("hist", None)

if "hist" not in st.session_state:
    st.session_state.hist = {"ultima": None, "linhas": deque(maxlen=15 * 60)}
H = st.session_state.hist


def hora(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat()


def recolher() -> dict:
    """Lê as fontes e guarda uma linha com as taxas desde a leitura anterior."""
    at = f.amostra()
    ant = H["ultima"]
    if at["m"] is not None:
        if ant and ant["m"] is not None and at["t"] - ant["t"] < 30:
            H["linhas"].append({"t": at["t"], "cadeia": f.cadeia(ant, at), "classes": f.classes(ant, at),
                                "fila_gargalo_ms": f.fila_gargalo_ms(at),
                                "parametros": (at["estado"] or {}).get("parametros")})
        H["ultima"] = at
    return at


def janela() -> list:
    lim = time.time() - janela_min * 60
    return [ln for ln in H["linhas"] if ln["t"] >= lim]


def grafico(df: pd.DataFrame, y: str, titulo: str, cor: str = "classe", escala=None, area=False,
            altura: int = 230):
    if df.empty:
        st.info(f"{titulo}: à espera de duas leituras do exportador.")
        return
    base = alt.Chart(df, title=titulo)
    marca = base.mark_area(opacity=0.7) if area else base.mark_line(strokeWidth=2)
    c = marca.encode(
        x=alt.X("hora:T", title=None, axis=alt.Axis(format="%H:%M:%S")),
        y=alt.Y(f"{y}:Q", title=None, stack=area or None),
        color=alt.Color(f"{cor}:N", title=None, scale=escala or alt.Undefined,
                        legend=alt.Legend(orient="top")),
        tooltip=[alt.Tooltip("hora:T", format="%H:%M:%S"), f"{cor}:N", alt.Tooltip(f"{y}:Q", format=",.2f")])
    st.altair_chart(c.properties(height=altura), width="stretch")


def num(x, casas=0) -> str:
    if x is None:
        return "—"
    return f"{x:,.{casas}f}".replace(",", " ")


# ------------------------------------------------------------------ cabeçalho
def cabecalho(at: dict) -> None:
    m, est = at["m"], at["estado"]
    simulado = bool(m and f.soma(m, "qosi_simulado")) or bool(est and est.get("simulado"))
    if simulado:
        st.warning("**Dados simulados** (monitor/simulador.py): servem só para experimentar o painel, "
                   "não vêm da rede.", icon="🧪")
    c1, c2, c3, c4 = st.columns(4)
    if m is None:
        c1.error("Exportador sem resposta (make monitor)", icon="⛔")
    elif f.modo_cadeia(m):
        c1.success("Exportador: VNFs em modo cadeia", icon="✅")
    else:
        c1.info("Exportador: VNFs em modo transparente", icon="ℹ️")
    if est is None:
        c2.warning("Controlador desligado (make controlador)", icon="⏸️")
    else:
        c2.success(f"Controlador ligado ({'QoS dinâmico ativo' if est.get('qos_ativo') else 'QoS em espera'})",
                   icon="✅")
    sess = len(est.get("sessoes", [])) if est else (f.soma(m, "qosi_fw_sessoes_ativas") if m else None)
    c3.metric("Sessões ativas", num(sess))
    cont = (est or {}).get("contagem", {})
    c4.metric("Mitigações A1 / A2", f"{cont.get('A1', 0)} / {cont.get('A2', 0)}" if est else "—")


# ------------------------------------------------------------------ cadeia
CARTAO = """
<div style="border:2px solid {borda};border-radius:10px;padding:8px 10px;height:100%;
            background:{fundo};font-size:0.85rem;line-height:1.35">
  <div style="font-weight:700;font-size:1.05rem">{nome}</div>
  <div style="color:#666;min-height:2.4em">{papel}</div>
  <div style="font-size:1.35rem;font-weight:700;color:#1a7f37">{enc}</div>
  <div style="color:#555">pacotes/s {rotulo}</div>
  <div style="font-size:1.35rem;font-weight:700;color:{cor_desc};margin-top:4px">{desc}</div>
  <div style="color:#555">descartados/s</div>
  <div style="color:#888;margin-top:6px">total: {enc_t} / {desc_t}</div>
  <div style="color:#b42318;margin-top:4px">{detalhe}</div>
</div>"""


def pagina_cadeia(at: dict) -> None:
    linhas = janela()
    if not linhas:
        st.info("À espera de duas leituras do exportador para calcular pacotes/s.")
        return
    nos = linhas[-1]["cadeia"]
    st.subheader("Cadeia de VNFs (sentido descendente: servidores → clientes)")
    cols = st.columns([4, 1] * (len(nos) - 1) + [4])
    for i, n in enumerate(nos):
        dpps = n["descartados_pps"] or 0
        det = "<br>".join(f"{k}: {num(v, 1)}/s" for k, v in n["detalhe"].items() if v > 0.05)
        cols[2 * i].markdown(CARTAO.format(
            nome=n["nome"], papel=n["papel"], rotulo=n["rotulo"],
            enc=num(n["encaminhados_pps"], 0), desc=num(n["descartados_pps"], 1),
            enc_t=num(n["encaminhados_total"]), desc_t=num(n["descartados_total"]),
            cor_desc="#b42318" if dpps > 0.05 else "#888", detalhe=det,
            borda="#b42318" if dpps > 0.05 else "#d0d7de", fundo="#fff5f5" if dpps > 0.05 else "#ffffff"),
            unsafe_allow_html=True)
        if i < len(nos) - 1:
            cols[2 * i + 1].markdown("<div style='text-align:center;font-size:2rem;padding-top:4.5rem'>→</div>",
                                     unsafe_allow_html=True)
    st.caption("Encaminhados: nas VNFs são os pacotes que saíram das duas interfaces (contadores do kernel), "
               "por isso a firewall e o classifier contam também o sentido ascendente, que não passa no policer "
               "nem no scheduler. Descartados: os contadores da própria função (nftables, tc police, HTB, fila "
               "do gargalo, regra drop do A1 no ovs-sn, meter do A2 no sw-acesso).")

    df = pd.DataFrame([{"hora": hora(ln["t"]), "nó": n["nome"], "descartados": n["descartados_pps"]}
                       for ln in linhas for n in ln["cadeia"] if n["descartados_pps"] is not None])
    df2 = pd.DataFrame([{"hora": hora(ln["t"]), "nó": n["nome"], "encaminhados": n["encaminhados_pps"]}
                        for ln in linhas for n in ln["cadeia"]
                        if n["encaminhados_pps"] is not None and n["nome"] in f.VNFS_CADEIA])
    a, b = st.columns(2)
    with a:
        grafico(df2, "encaminhados", "Pacotes/s que saem de cada VNF", cor="nó")
    with b:
        grafico(df, "descartados", "Descartados/s por nó", cor="nó", area=True)


# ------------------------------------------------------------------ classes
def pagina_classes(at: dict) -> None:
    linhas = janela()
    rows = [{"hora": hora(ln["t"]), "classe": f.NOME_CLASSE[c], **v}
            for ln in linhas for c, v in ln["classes"].items()]
    df = pd.DataFrame(rows)
    st.subheader("Classes de tráfego (saída do scheduler para o gargalo)")
    if linhas and linhas[-1]["classes"]:
        ult = linhas[-1]["classes"]
        for col, c in zip(st.columns(4), f.CLASSES):
            v = ult.get(c)
            if v:
                col.metric(f.NOME_CLASSE[c], f"{v['mbps']:.2f} Mbit/s",
                           f"{v['descartes_pps']:.1f} descartes/s · {v['perdas_pct']:.1f}% perdas",
                           delta_color="inverse" if v["descartes_pps"] > 0 else "off")
    elif linhas:
        st.info("Sem contadores do scheduler: as VNFs estão em modo transparente (make cadeia).")
    a, b = st.columns(2)
    with a:
        grafico(df, "mbps", "Débito por classe (Mbit/s)", escala=ESCALA_CLASSES)
        grafico(df, "perdas_pct", "Perdas por classe (% descartada no policer + scheduler)",
                escala=ESCALA_CLASSES)
    with b:
        grafico(df, "descartes_pps", "Descartes por classe (pacotes/s)", escala=ESCALA_CLASSES)
        grafico(df, "fila_kb", "Fila de cada classe no scheduler (KB)", escala=ESCALA_CLASSES)
    dg = pd.DataFrame([{"hora": hora(ln["t"]), "fila": "gargalo (descendente)", "ms": ln["fila_gargalo_ms"]}
                       for ln in linhas if ln["fila_gargalo_ms"] is not None])
    grafico(dg, "ms", "Atraso de fila no gargalo (ms = bytes em fila / 10 Mbit/s)", cor="fila", altura=180)
    st.caption("Latência e perdas fim a fim de cada classe (atraso num sentido do irtt para o VoIP, tempo de "
               "resposta do curl para a web) só se medem durante as experiências: ver «Resultados das "
               "experiências». Aqui a latência ao vivo vê-se pelas filas (scheduler e gargalo), e as perdas pelos "
               "descartes na cadeia.")


# ------------------------------------------------------------------ controlador e sessões
def tabela(dados, colunas: dict, vazio: str) -> None:
    if not dados:
        st.caption(vazio)
        return
    df = pd.DataFrame(dados)
    df = df[[c for c in colunas if c in df.columns]].rename(columns=colunas)
    st.dataframe(df, hide_index=True, width="stretch")


def pagina_controlador(at: dict) -> None:
    est = at["estado"]
    a, b = st.columns([2, 3])
    with a:
        st.subheader("Parâmetros de QoS")
        if est:
            p, base = est.get("parametros", {}), est.get("base", {})
            st.dataframe(pd.DataFrame([{"parâmetro": PARAMETROS.get(k, k), "atual (Mbit/s)": v,
                                        "C2 (Mbit/s)": base.get(k), "medido (Mbit/s)": est.get("taxas_mbps", {}).get(k)}
                                       for k, v in p.items()]), hide_index=True, width="stretch")
            st.caption("EF: policer (excesso descartado) e tecto da classe no HTB. AF4: policer (excesso "
                       "remarcado AF42) e garantia no HTB. BE e LE: garantias no HTB. Bulk/cliente: policer "
                       "por cliente. Como o HTB empresta a folga, o débito medido de AF4, BE e LE pode passar "
                       "a garantia.")
            cont = est.get("contagem", {})
            st.caption(f"Ajustes de QoS: {cont.get('alteracoes', 0)} · bloqueios A1: {cont.get('A1', 0)} · "
                       f"limites A2: {cont.get('A2', 0)} (desde que o controlador arrancou)")
        else:
            st.info("O controlador não está a correr (make controlador).")
    with b:
        dp = pd.DataFrame([{"hora": hora(ln["t"]), "parâmetro": PARAMETROS.get(k, k), "Mbit/s": v}
                           for ln in janela() if ln["parametros"] for k, v in ln["parametros"].items()])
        grafico(dp, "Mbit/s", "Parâmetros do controlador ao longo do tempo", cor="parâmetro")

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("**Bloqueios A1 ativos** (drop no ovs-sn)")
        tabela([{"ip": ip, "há (s)": round(time.time() - x.get("desde", time.time())), **x}
                for ip, x in (est or {}).get("bloqueios", {}).items()],
               {"ip": "origem", "há (s)": "há (s)", "detetor": "detetado por", "pps": "pps (sFlow)"},
               "Nenhum.")
    with c2:
        st.markdown("**Clientes limitados (A2)** (meter no sw-acesso)")
        tabela([{"cliente": c, "há (s)": round(time.time() - x.get("desde", time.time())), **x}
                for c, x in (est or {}).get("limitados", {}).items()],
               {"cliente": "cliente", "utilizador": "utilizador", "modo": "modo", "há (s)": "há (s)",
                "detetor": "detetado por"}, "Nenhum.")
    with c3:
        st.markdown("**Sessões** (controlo de acesso)")
        tabela((est or {}).get("sessoes", []),
               {"utilizador": "utilizador", "ip": "IP", "mac": "MAC", "restante_s": "expira em (s)"},
               "Nenhuma (ou o controlador está desligado).")

    st.subheader("Eventos")
    evs = f.eventos()
    cats = ["A1", "A2", "QoS", "sessões", "controlador"]
    escolha = st.multiselect("Mostrar", cats, default=["A1", "A2", "QoS", "sessões"], key="cats")
    sel = [e for e in reversed(evs) if e["categoria"] in escolha]
    if not sel:
        st.caption(f"Sem eventos em {f.EVENTOS}.")
    else:
        st.dataframe(pd.DataFrame([{"hora": e.get("hora", ""), "tipo": e["categoria"], "ação": e["acao"],
                                    "descrição": e.get("msg", "")} for e in sel[:200]]),
                     hide_index=True, width="stretch", height=360,
                     column_config={"descrição": st.column_config.TextColumn(width="large")})


# ------------------------------------------------------------------ resultados
RESULTADOS = [  # (título, unidade, [(coluna do resumo.csv, legenda)]); uma unidade por gráfico
    ("VoIP: atraso num sentido (irtt)", "ms", [("voip_atraso_p50_ms", "p50"), ("voip_atraso_p95_ms", "p95"),
                                               ("voip_atraso_p99_ms", "p99")]),
    ("VoIP: perdas", "%", [("voip_perdas_pct", "perdas")]),
    ("VoIP: jitter", "ms", [("voip_jitter_ms", "jitter")]),
    ("Web: tempo de resposta (curl, 100 KB)", "ms", [("web_resposta_p50_ms", "p50"),
                                                      ("web_resposta_p95_ms", "p95")]),
    ("Débito: vídeo e bulk", "Mbit/s", [("video_mbps", "vídeo"), ("bulk_mbps_total", "bulk (total)")]),
    ("Fila do gargalo", "ms", [("fila_media_ms", "média"), ("fila_max_ms", "máximo")]),
    ("Descartes no gargalo", "pacotes", [("fila_descartes", "descartes")]),
    ("Retransmissões do vídeo (TCP)", "segmentos", [("video_retrans", "retransmissões")]),
]


def pagina_resultados() -> None:
    st.subheader("Resultados das experiências")
    pastas = f.resultados()
    if not pastas:
        st.info(f"Sem resultados em {f.RESULTADOS} (o make cenario e o make experiencias criam lá uma pasta "
                "com resumo.csv).")
        return
    pasta, tipo = st.selectbox("Execução", pastas, format_func=lambda x: f"{x[0].name} ({x[1]})")
    if tipo == "experiencias":
        resultados_experiencias(pasta)
    else:
        resultados_cenario(pasta)


def resultados_cenario(pasta) -> None:
    r = f.resumo(pasta)
    configs = sorted(r)
    st.caption(f"make cenario: média das repetições de cada configuração em {pasta.name}/resumo.csv: "
               + ", ".join(configs))
    cols = st.columns(2)
    for i, (titulo, unidade, metricas) in enumerate(RESULTADOS):
        df = pd.DataFrame([{"config": c, "métrica": leg, "valor": r[c][k]}
                           for c in configs for k, leg in metricas if k in r[c]])
        with cols[i % 2]:
            if df.empty:
                continue
            ch = alt.Chart(df, title=f"{titulo} ({unidade})").mark_bar().encode(
                x=alt.X("config:N", title=None, axis=alt.Axis(labelAngle=0)),
                xOffset="métrica:N",
                y=alt.Y("valor:Q", title=None),
                color=alt.Color("métrica:N", title=None, legend=alt.Legend(orient="top")),
                tooltip=["config", "métrica", alt.Tooltip("valor:Q", format=",.2f")])
            st.altair_chart(ch.properties(height=240), width="stretch")
    with st.expander("Tabela completa"):
        st.dataframe(pd.DataFrame(r).round(3), width="stretch")


def resultados_experiencias(pasta) -> None:
    exps = f.experiencias(pasta)
    rotulo, d = st.selectbox("Experiência", exps, format_func=lambda x: x[0])
    linhas = f.resumo_exp(d)
    if not linhas:
        st.info(f"{d.name}/resumo.csv está vazio.")
        return
    df = pd.DataFrame(linhas)
    df["carga"] = df["variante"].map(f.carga)
    df["ic_baixo"] = df["media"] - df["ic95"].fillna(0)
    df["ic_alto"] = df["media"] + df["ic95"].fillna(0)
    metricas = list(dict.fromkeys(df["metrica"]))
    n = sorted(set(df["n"]))
    st.caption(f"make experiencias: média e intervalo de confiança a 95 % (t de Student) de "
               f"{'/'.join(map(str, n))} execuções por variante, em {pasta.name}/{d.name}/resumo.csv.")
    escolha = st.multiselect("Métricas", metricas, default=metricas[:4], key=f"met-{d}")
    por_carga = df["carga"].notna().all()
    ordem = list(dict.fromkeys(df["variante"]))
    cols = st.columns(2)
    for i, m in enumerate(escolha):
        dm = df[df["metrica"] == m]
        if por_carga:
            base = alt.Chart(dm, title=m)
            x = alt.X("carga:Q", title="carga oferecida (% do gargalo)")
            cor = alt.Color("config:N", title=None, legend=alt.Legend(orient="top"))
            ch = (base.mark_line(point=True).encode(x=x, y=alt.Y("media:Q", title=None), color=cor,
                                                    tooltip=["variante", alt.Tooltip("media:Q", format=",.3g"),
                                                             alt.Tooltip("ic95:Q", format=",.2g"), "n"])
                  + base.mark_errorbar().encode(x=x, y="ic_baixo:Q", y2="ic_alto:Q", color=cor))
        else:
            base = alt.Chart(dm, title=m)
            x = alt.X("variante:N", title=None, sort=ordem, axis=alt.Axis(labelAngle=0))
            ch = (base.mark_bar().encode(x=x, y=alt.Y("media:Q", title=None),
                                         tooltip=["variante", alt.Tooltip("media:Q", format=",.3g"),
                                                  alt.Tooltip("ic95:Q", format=",.2g"), "n"])
                  + base.mark_errorbar(color="black").encode(x=x, y="ic_baixo:Q", y2="ic_alto:Q"))
        with cols[i % 2]:
            st.altair_chart(ch.properties(height=240), width="stretch")
    with st.expander("Tabela completa"):
        st.dataframe(df[["variante", "config", "metrica", "media", "ic95", "n"]], hide_index=True,
                     width="stretch")


# ------------------------------------------------------------------ página
@st.fragment(run_every=intervalo)
def ao_vivo():
    at = recolher()
    cabecalho(at)
    if pagina == "Cadeia ao vivo":
        pagina_cadeia(at)
    elif pagina == "Classes de tráfego":
        pagina_classes(at)
    elif pagina == "Controlador e sessões":
        pagina_controlador(at)
    st.caption(f"Última leitura: {time.strftime('%H:%M:%S', time.localtime(at['t']))}"
               + "".join(f" · {k}: {v}" for k, v in at["erros"].items()))


ao_vivo()
if pagina == "Resultados das experiências":
    pagina_resultados()
