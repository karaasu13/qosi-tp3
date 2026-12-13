#!/usr/bin/env python3
"""
Gráficos das experiências (testes/experiencias.py), a partir do resumo.csv de cada
uma: média com o intervalo de confiança a 95 % em barra de erro.

  carga     uma linha por configuração em função da carga oferecida (atraso p95,
            jitter, perdas do VoIP e débito do vídeo)
  restantes barras por configuração (ou modo), um painel por métrica

    python3 testes/experiencias_graficos.py resultados/exp-...

Escreve <experiência>.png na pasta de cada experiência.
"""

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from experiencias import NUMERO  # noqa: E402

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError:
    raise SystemExit("falta o matplotlib: sudo apt-get install -y python3-matplotlib")

# a cor segue a configuração em todos os gráficos
COR = {"C0": "#257de0", "C1": "#f47230", "C2": "#00b894", "C3": "#f2a600"}
NEUTRA = "#257de0"
TEXTO, TEXTO2, GRELHA = "#191919", "#666666", "#e6e6e6"
DESC = {"C0": "C0 FIFO", "C1": "C1 fq_codel", "C2": "C2 cadeia", "C3": "C3 controlador"}
TITULOS = {
    "voip_atraso_p95_ms": "VoIP: atraso p95 (ms)", "voip_atraso_p50_ms": "VoIP: atraso p50 (ms)",
    "voip_jitter_ms": "VoIP: jitter (ms)", "voip_perdas_pct": "VoIP: perdas (%)",
    "video_mbps": "Vídeo: débito (Mbit/s)", "fila_media_ms": "Fila do gargalo: média (ms)",
    "bulk_recebido_mbps": "Bulk: débito recebido (Mbit/s)",
    "fila_total_media_ms": "Fila no caminho (gargalo + scheduler): média (ms)",
}
CARGA = ["voip_atraso_p95_ms", "voip_jitter_ms", "voip_perdas_pct", "video_mbps", "fila_total_media_ms",
         "bulk_recebido_mbps"]
LOG = {"voip_atraso_p95_ms", "voip_atraso_p50_ms", "voip_p95_antes_ms", "voip_p95_ataque_ms",
       "voip_sobe_p95_antes_ms", "voip_sobe_p95_ataque_ms", "fila_media_ms", "fila_total_media_ms", "atraso_p95_ms"}


def ler(f: Path) -> list:
    with open(f) as h:
        return [{**r, "media": float(r["media"]), "ic95": float(r["ic95"]) if r["ic95"] not in ("", "nan") else 0.0}
                for r in csv.DictReader(h)]


def estilo(ax, titulo: str) -> None:
    ax.set_title(titulo, fontsize=10, color=TEXTO, loc="left")
    ax.tick_params(axis="both", labelsize=8, colors=TEXTO2, length=0)
    ax.grid(axis="y", color=GRELHA, linewidth=0.8, zorder=0)
    for lado in ("top", "right", "left"):
        ax.spines[lado].set_visible(False)
    ax.spines["bottom"].set_color(GRELHA)


def grafico_carga(d: Path, linhas: list) -> None:
    metricas = [m for m in CARGA if any(r["metrica"] == m for r in linhas)]
    fig, axs = plt.subplots(2, 3, figsize=(13, 7), squeeze=False)
    for ax, m in zip(axs.flat, metricas):
        configs = sorted({r["config"] for r in linhas})
        for c in configs:
            pts = sorted((int(r["variante"].split("@")[1].rstrip("%")), r["media"], r["ic95"])
                         for r in linhas if r["metrica"] == m and r["config"] == c and r["media"] == r["media"])
            if not pts:
                continue
            x, y, e = zip(*pts)
            ax.errorbar(x, y, yerr=e, color=COR.get(c, NEUTRA), linewidth=2, marker="o", markersize=5,
                        capsize=3, label=DESC.get(c, c), zorder=3)
        if m in LOG:
            ax.set_yscale("log")
        ax.axvline(100, color=TEXTO2, linewidth=0.8, linestyle=(0, (3, 3)), zorder=1)
        ax.set_xlabel("carga oferecida (% do gargalo)", fontsize=8, color=TEXTO2)
        estilo(ax, TITULOS.get(m, m))
    for ax in list(axs.flat)[len(metricas):]:
        ax.axis("off")
    h, lab = axs.flat[0].get_legend_handles_labels()
    fig.legend(h, lab, loc="upper right", ncol=4, frameon=False, fontsize=9)
    fig.suptitle(f"{NUMERO.get('carga', '')} Carga: média de cada configuração com IC 95 %", fontsize=11, color=TEXTO, x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(d / "carga.png", dpi=150)
    plt.close(fig)


def grafico_barras(d: Path, linhas: list) -> None:
    variantes = list(dict.fromkeys(r["variante"] for r in linhas))
    metricas = list(dict.fromkeys(r["metrica"] for r in linhas))
    metricas = [m for m in metricas if any(r["metrica"] == m and r["media"] == r["media"] for r in linhas)]
    col = 3
    lin = (len(metricas) + col - 1) // col
    fig, axs = plt.subplots(lin, col, figsize=(4.4 * col, 3.1 * lin), squeeze=False)
    for ax, m in zip(axs.flat, metricas):
        idx = {r["variante"]: r for r in linhas if r["metrica"] == m}
        ys = [idx[v]["media"] if v in idx else float("nan") for v in variantes]
        es = [idx[v]["ic95"] if v in idx else 0 for v in variantes]
        cores = [COR.get(idx[v]["config"], NEUTRA) if v in idx and len({r["config"] for r in linhas}) > 1
                 else NEUTRA for v in variantes]
        ax.bar(range(len(variantes)), ys, yerr=es, color=cores, width=0.6, capsize=3, zorder=3,
               error_kw={"elinewidth": 1, "ecolor": TEXTO})
        if m in LOG and all(y > 0 for y in ys if y == y):
            ax.set_yscale("log")
        ax.set_xticks(range(len(variantes)), variantes, fontsize=8, rotation=20 if len(variantes) > 3 else 0)
        estilo(ax, TITULOS.get(m, m))
    for ax in list(axs.flat)[len(metricas):]:
        ax.axis("off")
    fig.suptitle(f"{NUMERO.get(d.name, '')} {d.name}: média com IC 95 %", fontsize=11, color=TEXTO, x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    fig.savefig(d / f"{d.name}.png", dpi=150)
    plt.close(fig)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    base = Path(sys.argv[1])
    feitos = []
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        f = d / "resumo.csv"
        if not f.exists():
            continue
        linhas = ler(f)
        (grafico_carga if d.name == "carga" else grafico_barras)(d, linhas)
        feitos.append(d.name)
    print(f"gráficos: {', '.join(feitos) or 'nenhum'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
