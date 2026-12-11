"""
Coletor sFlow v5 (RFC 3176 / sflow.org, versão 5) para o controlador.

O OVS amostra 1 em cada N pacotes em cada bridge com sFlow ligado e manda, por
UDP, o cabeçalho de cada pacote amostrado (registo "raw packet header") e,
periodicamente, os contadores das interfaces. Aqui interessa a primeira parte:
cada amostra representa N pacotes, por isso somar as amostras de uma origem e
multiplicar por N dá uma estimativa dos pacotes/s e bit/s dessa origem, sem ler
contadores de cada fluxo. É assim que se deteta um flood numa rede grande.

Uso:
    c = ColetorSFlow(porta=6343); c.arrancar()
    ...
    janela = c.janela()   # {(ifindex_entrada, ip_origem): Estimativa} desde a última chamada
"""

import socket
import struct
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field

ETH_IPV4, ETH_VLAN = 0x0800, 0x8100


@dataclass
class Amostra:
    entrada: int        # ifIndex da interface de entrada (no OVS: o ifindex do netdev)
    saida: int
    taxa: int           # 1 em cada `taxa` pacotes foi amostrado
    tamanho: int        # bytes do pacote original (frame)
    mac_origem: str = ""
    ip_origem: str = ""
    ip_destino: str = ""
    proto: int = 0
    porta_origem: int = 0
    porta_destino: int = 0


@dataclass
class Estimativa:
    amostras: int = 0
    pacotes: float = 0.0     # pacotes estimados (amostras × taxa)
    bytes: float = 0.0
    destinos: set = field(default_factory=set)
    protos: set = field(default_factory=set)
    por_destino: dict = field(default_factory=dict)   # ip de destino -> pacotes estimados

    def pps(self, dt: float) -> float:
        return self.pacotes / dt if dt > 0 else 0.0

    def mbps(self, dt: float) -> float:
        return self.bytes * 8 / dt / 1e6 if dt > 0 else 0.0


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def cabecalho_ethernet(h: bytes, a: Amostra) -> None:
    """Preenche a amostra com os campos L2/L3/L4 do cabeçalho Ethernet amostrado."""
    if len(h) < 14:
        return
    a.mac_origem = _mac(h[6:12])
    tipo, o = struct.unpack("!H", h[12:14])[0], 14
    while tipo == ETH_VLAN and len(h) >= o + 4:
        tipo, o = struct.unpack("!H", h[o + 2:o + 4])[0], o + 4
    if tipo != ETH_IPV4 or len(h) < o + 20:
        return
    ihl = (h[o] & 0x0F) * 4
    a.proto = h[o + 9]
    a.ip_origem = socket.inet_ntoa(h[o + 12:o + 16])
    a.ip_destino = socket.inet_ntoa(h[o + 16:o + 20])
    if a.proto in (6, 17) and len(h) >= o + ihl + 4:
        a.porta_origem, a.porta_destino = struct.unpack("!HH", h[o + ihl:o + ihl + 4])


def interpretar(dados: bytes) -> list:
    """Datagrama sFlow v5 -> lista de Amostra (só flow samples com cabeçalho Ethernet)."""
    res = []
    if len(dados) < 28:
        return res
    versao, tipo_end = struct.unpack("!II", dados[:8])
    if versao != 5:
        return res
    o = 8 + (4 if tipo_end == 1 else 16)
    o += 12                                    # sub-agente, sequência, uptime
    (n,) = struct.unpack("!I", dados[o:o + 4])
    o += 4
    for _ in range(n):
        if len(dados) < o + 8:
            break
        formato, comp = struct.unpack("!II", dados[o:o + 8])
        corpo, o = dados[o + 8:o + 8 + comp], o + 8 + comp
        empresa, fmt = formato >> 12, formato & 0xFFF
        if empresa != 0 or fmt not in (1, 3):
            continue                           # contadores ou formatos de outras empresas
        if fmt == 1:                           # flow sample
            _, _, taxa, _, _, ent, sai, nreg = struct.unpack("!8I", corpo[:32])
            ent, sai, p = ent & 0x3FFFFFFF, sai & 0x3FFFFFFF, 32
        else:                                  # expanded flow sample
            v = struct.unpack("!11I", corpo[:44])
            taxa, ent, sai, nreg, p = v[3], v[7], v[9], v[10], 44
        for _ in range(nreg):
            if len(corpo) < p + 8:
                break
            rfmt, rcomp = struct.unpack("!II", corpo[p:p + 8])
            reg, p = corpo[p + 8:p + 8 + rcomp], p + 8 + rcomp
            if rfmt == 1 and len(reg) >= 16:   # raw packet header
                proto_h, tam, _, hlen = struct.unpack("!4I", reg[:16])
                if proto_h != 1:               # 1 = Ethernet
                    continue
                a = Amostra(ent, sai, max(1, taxa), tam)
                cabecalho_ethernet(reg[16:16 + hlen], a)
                res.append(a)
    return res


class ColetorSFlow:
    """Recebe datagramas sFlow numa thread e agrega-os por (ifindex de entrada, IP de origem)."""

    def __init__(self, endereco: str = "127.0.0.1", porta: int = 6343):
        self.endereco, self.porta = endereco, porta
        self._trinco = threading.Lock()
        self._agg = defaultdict(Estimativa)
        self._t0 = time.time()
        self._parar = threading.Event()
        self.datagramas = 0
        self.amostras = 0
        self.sock = None

    def arrancar(self) -> "ColetorSFlow":
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.endereco, self.porta))
        self.sock.settimeout(0.5)
        threading.Thread(target=self._ciclo, daemon=True, name="sflow").start()
        return self

    def parar(self) -> None:
        self._parar.set()
        if self.sock:
            self.sock.close()

    def _ciclo(self) -> None:
        while not self._parar.is_set():
            try:
                dados, _ = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            amostras = interpretar(dados)
            with self._trinco:
                self.datagramas += 1
                for a in amostras:
                    self.registar(a)

    def registar(self, a: Amostra) -> None:
        self.amostras += 1
        e = self._agg[(a.entrada, a.ip_origem or a.mac_origem)]
        e.amostras += 1
        e.pacotes += a.taxa
        e.bytes += a.taxa * a.tamanho
        if a.ip_destino:
            e.destinos.add(a.ip_destino)
            e.por_destino[a.ip_destino] = e.por_destino.get(a.ip_destino, 0) + a.taxa
        e.protos.add(a.proto)

    def janela(self) -> tuple:
        """(segundos desde a última janela, {(ifindex, origem): Estimativa}) e recomeça."""
        with self._trinco:
            agora = time.time()
            dt, agg = agora - self._t0, self._agg
            self._agg, self._t0 = defaultdict(Estimativa), agora
        return dt, dict(agg)
