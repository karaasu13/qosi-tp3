"""
Cadeia de VNFs animada para o painel (st.components.v2): os pacotes correm da
esquerda (servidores) para a direita (clientes) e caem, a vermelho, no nó que os
descarta.

A animação corre no browser e não volta a começar a cada atualização: o painel
só lhe manda os pacotes/s novos (data) e ela ajusta a densidade dos pontos.

  densidade  pontos por segundo = 5 * log10(1 + pacotes/s), até 24
             (1 pps ~ 1,5 pontos/s, 100 pps ~ 10, 10 000 pps ~ 20): dá para ver
             tanto o VoIP como um flood, e o número exato está por baixo do nó
  cor        antes do classifier os pacotes ainda não têm classe (cinzento); a
             partir dele, a cor de cada ponto é sorteada pela proporção de
             pacotes/s de cada classe à saída do scheduler
"""

import streamlit as st

JS = r"""
export default function (component) {
  const { data, parentElement } = component;
  const root = parentElement;
  let S = root.__fluxo;
  if (!S) {
    const cv = document.createElement("canvas");
    cv.style.width = "100%";
    cv.style.height = "190px";
    cv.style.display = "block";
    root.appendChild(cv);
    S = root.__fluxo = { cv, parts: [], acc: {}, t: performance.now(), raf: null, data: null };
    S.ro = new ResizeObserver(() => dimensionar(S));
    S.ro.observe(cv);
    dimensionar(S);
  }
  S.data = data;
  if (!S.raf) S.raf = requestAnimationFrame((t) => passo(S, t));
  return () => {
    if (S.raf) cancelAnimationFrame(S.raf);
    S.raf = null;
  };
}

function dimensionar(S) {
  const r = window.devicePixelRatio || 1;
  S.W = S.cv.clientWidth; S.H = S.cv.clientHeight;
  S.cv.width = Math.round(S.W * r); S.cv.height = Math.round(S.H * r);
  S.cv.getContext("2d").setTransform(r, 0, 0, r, 0, 0);
}

const vis = (pps) => (pps > 0 ? Math.min(24, 5 * Math.log10(1 + pps)) : 0);
const CORES = { ef: "#e5484d", af4: "#3e8ef7", be: "#30a46c", le: "#9b6ef3" };
const fmt = (x, c = 0) => (x == null ? "—" : x.toLocaleString("pt-PT", { maximumFractionDigits: c, minimumFractionDigits: c }));

function corTexto(S) {
  const c = getComputedStyle(S.cv).color || "rgb(49,51,63)";
  return c;
}

function corClasse(classes) {
  const tot = Object.values(classes || {}).reduce((a, b) => a + b, 0);
  if (!(tot > 0)) return null;
  let r = Math.random() * tot;
  for (const [c, v] of Object.entries(classes)) { if ((r -= v) <= 0) return CORES[c] || null; }
  return null;
}

// nós numa ou mais linhas (em ecrãs estreitos a cadeia passa à linha seguinte)
const LINHA = 150, TOPO = 52;
function geometria(S) {
  const nos = S.data.nos, n = nos.length;
  const w = Math.max(82, Math.min(108, S.W / (n * 2.0))), h = 56, gmin = 36;
  const k = Math.max(1, Math.min(n, Math.floor((S.W + gmin) / (w + gmin))));
  const linhas = Math.ceil(n / k);
  const alt = linhas * LINHA + 40;
  if (S.cv.clientHeight !== alt) { S.cv.style.height = alt + "px"; dimensionar(S); }
  const gap = (S.W - k * w) / (k + 1);
  return nos.map((no, i) => {
    const r = Math.floor(i / k), c = i % k;
    return { ...no, x: gap + c * (w + gap), y: TOPO + r * LINHA, w, h, r };
  });
}

// segmento entre dois nós seguidos: na mesma linha, de lado a lado; senão, de baixo para cima
function seg(a, b) {
  if (a.r === b.r) return [a.x + a.w, a.y + a.h / 2, b.x, b.y + b.h / 2];
  return [a.x + a.w / 2, a.y + a.h + 40, b.x + b.w / 2, b.y - 22];
}

function passo(S, t) {
  const dt = Math.min(0.1, (t - S.t) / 1000); S.t = t;
  const ctx = S.cv.getContext("2d");
  const W = S.W, H = S.H, txt = corTexto(S);
  ctx.clearRect(0, 0, W, H);
  if (!S.data || !S.data.nos || !W) { S.raf = requestAnimationFrame((x) => passo(S, x)); return; }
  const G = geometria(S);
  const neutro = txt.replace("rgb(", "rgba(").replace(")", ",0.55)");
  const fraco = txt.replace("rgb(", "rgba(").replace(")", ",0.18)");
  const ymid = (g) => g.y + g.h / 2;

  // ligações e criação de pontos
  for (let i = 0; i < G.length - 1; i++) {
    const a = G[i], b = G[i + 1], pps = a.sai || 0;
    ctx.strokeStyle = fraco; ctx.lineWidth = 2 + Math.min(6, vis(pps) / 5);
    ctx.setLineDash(pps > 0 ? [] : [4, 4]);
    const [x0, y0, x1, y1] = seg(a, b);
    ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke();
    ctx.setLineDash([]);
    const k = "l" + i;
    S.acc[k] = (S.acc[k] || 0) + vis(pps) * dt;
    while (S.acc[k] >= 1) {
      S.acc[k] -= 1;
      const cor = a.classificado ? (corClasse(S.data.classes) || neutro) : neutro;
      S.parts.push({ tipo: "l", i, p: Math.random() * 0.05, dy: (Math.random() - 0.5) * 8, cor });
    }
  }
  // pontos descartados em cada nó
  G.forEach((g, i) => {
    const k = "d" + i;
    S.acc[k] = (S.acc[k] || 0) + vis(g.desc || 0) * dt;
    while (S.acc[k] >= 1) {
      S.acc[k] -= 1;
      S.parts.push({ tipo: "d", i, x: g.x + g.w * (0.2 + 0.6 * Math.random()), y: g.y + g.h, vy: 20 + 30 * Math.random(), vida: 0 });
    }
  });
  // mover e desenhar os pontos
  const vivos = [];
  for (const q of S.parts) {
    if (q.tipo === "l") {
      const a = G[q.i], b = G[q.i + 1];
      if (!a || !b) continue;
      q.p += dt / 1.6;
      if (q.p >= 1) continue;
      const [x0, y0, x1, y1] = seg(a, b);
      const x = x0 + (x1 - x0) * q.p, y = y0 + (y1 - y0) * q.p + q.dy;
      ctx.fillStyle = q.cor; ctx.beginPath(); ctx.arc(x, y, 2.8, 0, 6.283); ctx.fill();
    } else {
      q.vy += 160 * dt; q.y += q.vy * dt; q.vida += dt;
      if (q.y > G[q.i].y + LINHA - 20 || q.y > H - 8) continue;
      ctx.fillStyle = "rgba(229,72,77," + Math.max(0.15, 1 - q.vida / 1.6) + ")";
      ctx.beginPath(); ctx.arc(q.x, q.y, 3.2, 0, 6.283); ctx.fill();
    }
    vivos.push(q);
  }
  S.parts = vivos.slice(-1500);

  // nós
  ctx.textAlign = "center";
  for (const g of G) {
    const larga = (g.desc || 0) > 0.05;
    ctx.fillStyle = larga ? "rgba(229,72,77,0.10)" : fraco.replace(",0.18)", ",0.06)");
    ctx.strokeStyle = larga ? "#e5484d" : fraco.replace(",0.18)", ",0.45)");
    ctx.lineWidth = larga ? 2 : 1.2;
    ctx.beginPath(); ctx.roundRect(g.x, g.y, g.w, g.h, 10); ctx.fill(); ctx.stroke();
    ctx.fillStyle = txt; ctx.font = "600 13.5px sans-serif";
    ctx.fillText(g.nome, g.x + g.w / 2, g.y + 24);
    ctx.fillStyle = neutro; ctx.font = "10.5px sans-serif";
    ctx.fillText(g.papel, g.x + g.w / 2, g.y + 41);
    // por cima: pacotes/s que saem; por baixo (no "lixo"): descartados/s
    ctx.fillStyle = "#30a46c"; ctx.font = "600 13px sans-serif";
    if (!g.fim) ctx.fillText(g.sai == null ? "—" : fmt(g.sai) + " pkt/s", g.x + g.w / 2, g.y - 12);
    if (larga) {
      ctx.fillStyle = "#e5484d"; ctx.font = "600 13px sans-serif";
      ctx.fillText("▼ " + fmt(g.desc, g.desc < 10 ? 1 : 0) + "/s", g.x + g.w / 2, g.y + g.h + 20);
      if (g.motivo) {
        ctx.font = "11px sans-serif";
        ctx.fillText(g.motivo, g.x + g.w / 2, g.y + g.h + 36);
      }
    }
  }
  S.raf = requestAnimationFrame((x) => passo(S, x));
}
"""

CSS = ":host { display:block; color: var(--st-text-color); }"

_componente = st.components.v2.component("qosi_fluxo_cadeia", js=JS, css=CSS)

PAPEL = {"servidores": "origem", "ovs-sn": "entrada (A1)", "fw": "firewall", "cl": "classifier",
         "po": "policer", "sc": "scheduler", "gargalo": "10 Mbit/s", "clientes": "sw-acesso (A2)"}


def dados(nos: list, classes: dict) -> dict:
    """Converte a saída de fontes.cadeia() no que a animação desenha.

    Cada nó tem `sai` (pacotes/s para o nó seguinte) e `desc` (descartados/s, com o
    motivo principal). Acrescenta "servidores" à esquerda (o que chega ao ovs-sn) e
    troca o sw-acesso por "clientes": chega-lhes o que passou no gargalo, e os
    descartes são os do meter A2, no que eles enviam."""
    p = {n["nome"]: n for n in nos}

    def motivo(n):
        d = {k: v for k, v in n["detalhe"].items() if v > 0.05}
        return max(d, key=d.get) if d else ""

    def no(nome, sai, desc=0.0, mot="", classificado=False, fim=False):
        return {"nome": nome, "papel": PAPEL.get(nome, ""), "sai": sai, "desc": desc or 0.0,
                "motivo": mot, "classificado": classificado, "fim": fim}

    ovs, garg, acc = p.get("ovs-sn"), p.get("gargalo"), p.get("sw-acesso")
    chega = None
    if ovs and ovs["encaminhados_pps"] is not None:
        chega = ovs["encaminhados_pps"] + (ovs["descartados_pps"] or 0)
    res = [no("servidores", chega)]
    for nome in ("ovs-sn", "fw", "cl", "po", "sc", "gargalo"):
        n = p.get(nome)
        if n:
            res.append(no(nome, n["encaminhados_pps"], n["descartados_pps"], motivo(n),
                          classificado=nome in ("cl", "po", "sc", "gargalo")))
    res.append(no("clientes", None, (acc or {}).get("descartados_pps"), motivo(acc) if acc else "", fim=True))
    return {"nos": res, "classes": {c: v["pps"] for c, v in (classes or {}).items() if v.get("pps")}}


def cadeia_animada(nos: list, classes: dict) -> None:
    _componente(key="fluxo-cadeia", data=dados(nos, classes), height="content")
