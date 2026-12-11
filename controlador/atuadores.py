"""
Atuação do controlador nas VNFs, sem as reiniciar (o tráfego não é interrompido).

  policer   cada token bucket tem um índice fixo (vnf-policer): 10 EF, 20 AF41,
            30.. bulk por cliente. `tc actions replace action police index N ...`
            muda o débito no sítio, sem tocar nos filtros.
  scheduler `tc class change` muda rate/ceil de uma classe HTB a quente.

Se a mudança no sítio falhar (p. ex. um kernel sem suporte), o policer é
reconfigurado de raiz com os valores novos (o vnf-policer aceita-os por variável
de ambiente), o que perde os contadores mas mantém o comportamento certo.
"""

import re

from politica import TOTAL, Parametros

IDX_EF, IDX_AF41, IDX_BULK0 = 10, 20, 30
BURST = {IDX_EF: "15k", IDX_AF41: "30k"}
BULK_BURST = "128k"
EXCESSO = {IDX_EF: "drop", IDX_AF41: "continue"}   # o bulk também é drop
CLASSES = {"ef": "1:10", "af4": "1:20", "be": "1:30", "le": "1:40"}
PRIO = {"ef": 0, "af4": 1, "be": 2, "le": 3}


def kbit(mbps: float) -> int:
    return int(round(mbps * 1000))


class AtuadorVNFs:
    def __init__(self, ex, n_bulk: int = 3):
        """ex(vnf, comando) -> (rc, saída)."""
        self.ex = ex
        self.n_bulk = n_bulk
        self.recurso = 0       # vezes que foi preciso reconfigurar o policer de raiz

    # ----------------------------------------------------------- policer
    def _police(self, idx: int, mbps: float) -> bool:
        burst = BURST.get(idx, BULK_BURST)
        exc = EXCESSO.get(idx, "drop")
        rc, _ = self.ex("po", f"tc actions replace action police index {idx} rate {kbit(mbps)}kbit "
                              f"burst {burst} conform-exceed {exc}/pipe")
        return rc == 0 and abs(self.ler_police(idx) - kbit(mbps)) <= max(8, kbit(mbps) * 0.02)

    def ler_police(self, idx: int) -> float:
        """Débito atual do token bucket `idx`, em kbit/s (-1 se não existir)."""
        rc, out = self.ex("po", f"tc actions get action police index {idx}")
        m = re.search(r"rate (\d+(?:\.\d+)?)([KMG]?)bit", out) if rc == 0 else None
        if not m:
            return -1
        return float(m.group(1)) * {"": 1e-3, "K": 1, "M": 1e3, "G": 1e6}[m.group(2)]

    def _policer_de_raiz(self, p: Parametros) -> None:
        self.recurso += 1
        self.ex("po", f"EF_RATE={kbit(p.ef)}kbit VIDEO_RATE={kbit(p.af4)}kbit "
                      f"BULK_CLIENTE={kbit(p.bulk)}kbit vnf-policer")

    def policer(self, p: Parametros, quais: set) -> None:
        idx = []
        if "ef" in quais:
            idx.append((IDX_EF, p.ef))
        if "af4" in quais:
            idx.append((IDX_AF41, p.af4))
        if "bulk" in quais:
            idx += [(IDX_BULK0 + k, p.bulk) for k in range(self.n_bulk)]
        if idx and not all(self._police(i, v) for i, v in idx):
            self._policer_de_raiz(p)

    # ----------------------------------------------------------- scheduler
    def scheduler(self, p: Parametros, quais: set) -> None:
        for c in ("ef", "af4", "be", "le"):
            if c not in quais:
                continue
            rate = getattr(p, c)
            ceil = rate if c == "ef" else TOTAL   # EF: tecto = garantia (prioridade estrita limitada)
            self.ex("sc", f"tc class change dev eth1 parent 1:1 classid {CLASSES[c]} htb "
                          f"rate {kbit(rate)}kbit ceil {kbit(ceil)}kbit prio {PRIO[c]} burst 15k")

    def aplicar(self, p: Parametros, quais: set) -> None:
        """Aplica os parâmetros `quais` (ef, af4, be, le, bulk) às VNFs."""
        self.policer(p, quais & {"ef", "af4", "bulk"})
        self.scheduler(p, quais & {"ef", "af4", "be", "le"})
