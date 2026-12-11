#!/usr/bin/env python3
"""
Gráficos da calibração dos limiares (testes/calibracao.py): para cada grandeza, as
amostras de cada segundo do tráfego normal, do que o limiar deve apanhar e dos
casos à parte, com o limiar a tracejado. Um limiar bem escolhido fica entre os
pontos azuis (normal) e os cor de laranja (alvo), com espaço dos dois lados.
Nas escalas logarítmicas, os segundos com valor 0 aparecem no fundo do eixo (0,01).

    python3 testes/calibracao_graficos.py resultados/calibracao-...

Escreve calibracao.png (todas as grandezas) e um PNG por grandeza na mesma pasta.
Precisa do matplotlib (na VM: sudo apt-get install -y python3-matplotlib).
"""

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import calibracao as cal  # noqa: E402

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError:
    raise SystemExit("falta o matplotlib: sudo apt-get install -y python3-matplotlib")

COR = {"normal": "#257de0", "alvo": "#f47230", "outro": "#00b894"}
TEXTO, TEXTO2, GRELHA = "#191919", "#666666", "#e6e6e6"
NOMES = {   # rótulo de cada grupo, por grandeza
    "a1_sflow_pps": {"normal": "servidores e\nacessos negados", "outro": "varrimento e\nA1 lento", "alvo": "flood A1"},
    "fw_bloqueados_pps": {"normal": "acessos\nnegados", "outro": "varrimento", "alvo": "A1 e\nA1 lento"},
    "ef_descartes_s": {"normal": "VoIP no\ncontrato", "alvo": "VoIP acima\ndo contrato"},
    "af4_uso": {"normal": "vídeo 4 Mbit/s", "alvo": "vídeo 6,5 Mbit/s"},
    "af42_frac": {"normal": "vídeo 4 Mbit/s", "alvo": "vídeo 6,5 Mbit/s"},
}
NOMES_A2 = {"normal": "clientes normais\n(com upload)", "alvo": "flood A2"}
NOMES["a2_resposta"] = NOMES["a2_sflow_resposta"] = {"normal": "upload TCP\nlegítimo", "alvo": "flood A2"}
LOG = {"a1_sflow_pps", "fw_bloqueados_pps", "a2_mbps", "a2_pps", "a2_norm", "a2_regra", "a2_sflow_regra",
       "a2_resposta", "a2_sflow_resposta"}


def grupos(d: Path) -> dict:
    res = {}
    for linha in (d / "amostras.jsonl").read_text().splitlines():
        if not linha.strip():
            continue
        o = json.loads(linha)
        if o.get("t_fase", 0) < cal.AQUECER_S:
            continue
        for g, k, v in cal.valores(o):
            c = cal.classe(g, o["fase"], k)
            if c:
                res.setdefault(g, {}).setdefault(c, []).append(v)
    return res


def painel(ax, g: str, dados: dict) -> None:
    lim, desc, decide, _ = cal.LIMIARES[g]
    nomes = NOMES.get(g, NOMES_A2)
    ordem = [c for c in ("normal", "outro", "alvo") if dados.get(c)]
    rnd = random.Random(1)
    piso = 0.01 if g in LOG else None
    for i, c in enumerate(ordem):
        vs = [max(v, piso) if piso else v for v in dados[c]]
        xs = [i + rnd.uniform(-0.18, 0.18) for _ in vs]
        ax.scatter(xs, vs, s=14, color=COR[c], alpha=0.55, linewidths=0, zorder=3,
                   label=nomes.get(c, c).replace("\n", " "))
    ax.axhline(lim if lim > 0 else 0.5, color=TEXTO, linestyle=(0, (4, 3)), linewidth=1.2, zorder=2)
    ax.annotate(f"limiar {lim:g}" if lim > 0 else "limiar: qualquer descarte", xy=(1, lim if lim > 0 else 0.5),
                xycoords=("axes fraction", "data"), xytext=(-4, 4), textcoords="offset points",
                ha="right", va="bottom", fontsize=8, color=TEXTO)
    if g in LOG:
        ax.set_yscale("log")
    ax.set_xticks(range(len(ordem)), [nomes.get(c, c) for c in ordem], fontsize=8, color=TEXTO2)
    ax.set_xlim(-0.6, len(ordem) - 0.4)
    ax.set_title(g + ("" if decide else "  (informativo)"), fontsize=10, color=TEXTO, loc="left", pad=18)
    ax.text(0, 1.02, desc, transform=ax.transAxes, fontsize=7, color=TEXTO2, va="bottom")
    ax.tick_params(axis="y", labelsize=8, colors=TEXTO2, length=0)
    ax.tick_params(axis="x", length=0)
    ax.grid(axis="y", color=GRELHA, linewidth=0.8, zorder=0)
    for lado in ("top", "right", "left"):
        ax.spines[lado].set_visible(False)
    ax.spines["bottom"].set_color(GRELHA)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    d = Path(sys.argv[1])
    gs = grupos(d)
    nomes = [g for g in cal.LIMIARES if g in gs]
    colunas = 3
    linhas = (len(nomes) + colunas - 1) // colunas
    fig, axs = plt.subplots(linhas, colunas, figsize=(4.2 * colunas, 3.6 * linhas), squeeze=False)
    for ax, g in zip(axs.flat, nomes):
        painel(ax, g, gs[g])
    for ax in list(axs.flat)[len(nomes):]:
        ax.axis("off")
    fig.suptitle(f"Calibração dos limiares: cada ponto é um segundo medido ({d.name})",
                 fontsize=11, color=TEXTO, x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    fig.savefig(d / "calibracao.png", dpi=150)
    plt.close(fig)
    for g in nomes:
        fig, ax = plt.subplots(figsize=(5, 3.8))
        painel(ax, g, gs[g])
        fig.tight_layout()
        fig.savefig(d / f"calibracao_{g}.png", dpi=150)
        plt.close(fig)
    print(f"gráficos em {d}: calibracao.png e {len(nomes)} por grandeza")
    return 0


if __name__ == "__main__":
    sys.exit(main())
