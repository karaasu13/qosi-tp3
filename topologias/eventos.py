"""
Registo de eventos do plano de controlo (sessões, controlador), num ficheiro JSONL.

Cada linha é um objeto {"t": epoch, "hora": "HH:MM:SS", "origem": ..., "tipo": ..., ...}.
O painel e os testes leem daqui; o ficheiro fica em /tmp/qosi, que é partilhado
pelo host da VM e pelos nós do CORE.
"""

import json
import os
import threading
import time
from pathlib import Path

DIR_RUN = Path(os.environ.get("QOSI_RUN", "/tmp/qosi"))
FICHEIRO = DIR_RUN / "eventos.jsonl"
_trinco = threading.Lock()


def registar(origem: str, tipo: str, msg: str = "", **dados) -> dict:
    ev = {"t": round(time.time(), 3), "hora": time.strftime("%H:%M:%S"),
          "origem": origem, "tipo": tipo, "msg": msg, **dados}
    with _trinco:
        DIR_RUN.mkdir(parents=True, exist_ok=True)
        with open(FICHEIRO, "a") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    if os.environ.get("QOSI_EVENTOS_ECRA", "1") == "1":
        print(f"[{ev['hora']}] {origem}: {msg or tipo}", flush=True)
    return ev


def ler(desde: float = 0, origem: str = None) -> list:
    """Eventos com t >= desde (e da origem dada, se houver)."""
    if not FICHEIRO.exists():
        return []
    res = []
    with open(FICHEIRO) as f:
        for ln in f:
            try:
                ev = json.loads(ln)
            except ValueError:
                continue
            if ev.get("t", 0) >= desde and (origem is None or ev.get("origem") == origem):
                res.append(ev)
    return res
