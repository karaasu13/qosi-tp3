"""
Operações do controlador sobre as bridges OVS do CORE (ovs-sn e sw-acesso):
sFlow, estatísticas das portas, regras OpenFlow temporárias e meters.

Todas as regras do controlador levam um cookie próprio, para se poderem listar e
apagar sem tocar nas regras da cadeia (cookie 0) nem nas do CORE.
"""

import re
import subprocess

COOKIE_A1 = 0xA1       # bloqueios de floods externos (ovs-sn)
COOKIE_A2 = 0xA2       # limites / quarentenas de clientes (sw-acesso)


def _run(args: list, check: bool = True) -> str:
    r = subprocess.run(args, text=True, capture_output=True, timeout=10)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


def ifindex(dev: str) -> int:
    with open(f"/sys/class/net/{dev}/ifindex") as f:
        return int(f.read())


class Bridge:
    def __init__(self, nome: str):
        self.nome = nome
        self.of13 = False

    # ----------------------------------------------------------- portas
    def ofport(self, dev: str) -> int:
        return int(_run(["ovs-vsctl", "get", "Interface", dev, "ofport"]).strip())

    def estatisticas(self) -> dict:
        """{ofport: {"rx_pkts", "rx_bytes", "tx_pkts", "tx_bytes"}} (ovs-ofctl dump-ports)."""
        out = _run(["ovs-ofctl", "dump-ports", self.nome])
        res, atual = {}, None
        for ln in out.splitlines():
            m = re.match(r"\s*port\s+(\S+?):\s+rx pkts=(\d+), bytes=(\d+)", ln)
            if m:
                atual = None if m.group(1) == "LOCAL" else int(m.group(1))
                if atual is not None:
                    res[atual] = {"rx_pkts": int(m.group(2)), "rx_bytes": int(m.group(3)),
                                  "tx_pkts": 0, "tx_bytes": 0}
                continue
            m = re.match(r"\s*tx pkts=(\d+), bytes=(\d+)", ln)
            if m and atual is not None:
                res[atual]["tx_pkts"], res[atual]["tx_bytes"] = int(m.group(1)), int(m.group(2))
        return res

    # ----------------------------------------------------------- sFlow
    def ativar_sflow(self, alvo: str = "127.0.0.1:6343", amostragem: int = 64, polling: int = 1) -> None:
        self.desativar_sflow()
        _run(["ovs-vsctl", "--", "--id=@s", "create", "sflow", f'target="{alvo}"', "header=128",
              f"sampling={amostragem}", f"polling={polling}", "--", "set", "bridge", self.nome, "sflow=@s"])

    def desativar_sflow(self) -> None:
        _run(["ovs-vsctl", "clear", "bridge", self.nome, "sflow"], check=False)

    # ----------------------------------------------------------- OpenFlow
    def ativar_of13(self) -> None:
        """Meters precisam de OpenFlow 1.3; o 1.0 continua ativo para o resto."""
        _run(["ovs-vsctl", "set", "bridge", self.nome, "protocols=OpenFlow10,OpenFlow13"])
        self.of13 = True

    def _ofctl(self, *args, check: bool = True) -> str:
        pre = ["ovs-ofctl"] + (["-O", "OpenFlow13"] if self.of13 else [])
        return _run(pre + list(args), check=check)

    def add_regra(self, regra: str) -> None:
        self._ofctl("add-flow", self.nome, regra)

    def apagar_regras(self, correspondencia: str) -> None:
        self._ofctl("del-flows", self.nome, correspondencia, check=False)

    def regras(self, cookie: int) -> list:
        """Regras com este cookie: [{"in_port", "nw_src", "n_packets", "n_bytes", "texto"}]."""
        out = self._ofctl("--no-names", "dump-flows", self.nome, f"cookie={cookie:#x}/-1", check=False)
        res = []
        for ln in out.splitlines():
            if "cookie=" not in ln:
                continue
            d = {"texto": ln.strip()}
            for k in ("in_port", "nw_src", "n_packets", "n_bytes", "duration", "hard_timeout",
                      "idle_timeout"):
                m = re.search(rf"\b{k}=([^,\s]+)", ln)
                if m:
                    d[k] = m.group(1)
            res.append(d)
        return res

    def add_meter(self, ident: int, kbps: int, burst_kb: int) -> None:
        self._ofctl("del-meter", self.nome, f"meter={ident}", check=False)
        self._ofctl("add-meter", self.nome,
                    f"meter={ident},kbps,burst,band=type=drop,rate={kbps},burst_size={burst_kb}")

    def apagar_meter(self, ident: int) -> None:
        self._ofctl("del-meter", self.nome, f"meter={ident}", check=False)
