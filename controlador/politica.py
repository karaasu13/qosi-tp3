"""
Decisões do controlador, separadas da recolha e da atuação (para se poderem testar
sem rede: testes/test_controlador.py).

QoS dinâmico (C3)
-----------------
Os parâmetros estáticos da C2 (policer e scheduler) são o ponto de partida. A cada
segundo o controlador olha para o débito de cada classe (média móvel) e para os
contadores do policer e ajusta:

  bulk  limite por cliente do policer. Sobe quando há folga (o que EF, AF4 e BE não
        usam, pelo pico dos últimos 10 s) e há poucos clientes bulk ativos; desce logo
        que as classes prioritárias pedem mais.
        Nunca fica abaixo do contrato da C2 (3 Mbit/s): o objetivo é não desperdiçar
        a ligação, não tirar ao bulk o que ele já tinha.
  EF    débito do policer e tecto do scheduler. Sobe (até 2 Mbit/s) quando o policer
        está a descartar VoIP, ou seja, há mais chamadas do que o contrato prevê;
        volta ao contrato quando o uso cai para menos de metade. Tem prioridade sobre
        o que o AF4 tiver acima do contrato: se a subida não cabe nas garantias, o AF4
        devolve o que for preciso (nunca abaixo do contrato da C2).
  AF4   débito do policer e garantia do scheduler para o vídeo. Sobe quando o vídeo
        pede mais do que o contrato: usa pelo menos o contrato e há pacotes a ser
        remarcados AF42 (remarcação com o débito abaixo do contrato são rajadas, que
        um débito maior não resolve; calibrado em testes/calibracao.py: o vídeo de
        4 Mbit/s chega a 0,89 do contrato, o de 6,5 fica acima de 1,3). Desce quando o
        vídeo deixa de precisar.
  BE    a garantia da web encolhe (até 1 Mbit/s) só para caber o que o EF e o AF4
        pediram; a soma das garantias nunca passa de 9 Mbit/s (0,5 abaixo dos 9,5
        do scheduler).

Para não oscilar há histerese em todos: sobe devagar, só depois de a condição se
manter vários segundos, e desce depressa (bulk) ou depois de um período longo de
pouco uso (EF, AF4); os limiares de subida e de descida estão afastados.

Floods
------
DetetorLimiar confirma uma chave (origem, porta...) quando o valor medido passa o
limiar em N janelas seguidas; esquece-a quando fica abaixo de limiar × fator de
reposição durante M janelas.
"""

import math
from collections import deque
from dataclasses import asdict, dataclass, field

TOTAL = 9.5             # Mbit/s do scheduler
SOMA_GARANTIAS = 9.0    # máximo para EF + AF4 + BE + LE


@dataclass
class Parametros:
    """Valores atuais (Mbit/s). Os por omissão são os da C2."""
    ef: float = 1.0       # policer EF e rate = ceil da classe EF
    af4: float = 5.0      # policer AF41 e rate da classe AF4
    be: float = 2.0       # rate da classe BE
    le: float = 0.5       # rate da classe LE
    bulk: float = 3.0     # policer LE por cliente

    def dict(self) -> dict:
        return asdict(self)


@dataclass
class Medida:
    """O que o controlador mediu num intervalo de `dt` segundos."""
    dt: float
    taxa: dict                      # classe do scheduler (ef, af4, be, le) -> Mbit/s
    ef_descartes: int = 0           # pacotes EF descartados pelo policer no intervalo
    af41_pacotes: int = 0           # pacotes AF41 que chegaram ao policer
    af42_pacotes: int = 0           # pacotes remarcados AF42
    bulk_pacotes: dict = field(default_factory=dict)   # cliente -> pacotes no policer


@dataclass
class Alteracao:
    parametro: str
    antes: float
    depois: float
    motivo: str


class PoliticaQoS:
    def __init__(self, base: Parametros = None, alfa: float = 0.5,
                 bulk_max: float = TOTAL, bulk_passo: float = 1.0, bulk_subir_s: int = 3,
                 ef_max: float = 2.0, ef_passo: float = 0.25, ef_subir_s: int = 2, ef_descer_s: int = 10,
                 af4_max: float = 7.0, af4_passo: float = 0.5, af4_subir_s: int = 3,
                 af4_descer_s: int = 10, af42_limiar: float = 0.05, af4_uso_min: float = 1.0,
                 be_min: float = 1.0, bulk_ativo_pps: float = 20, bulk_janela_pico: int = 10):
        self.base = base or Parametros()
        self.p = Parametros(**self.base.dict())
        self.alfa = alfa
        self.bulk_max, self.bulk_passo, self.bulk_subir_s = bulk_max, bulk_passo, bulk_subir_s
        self.ef_max, self.ef_passo, self.ef_subir_s, self.ef_descer_s = ef_max, ef_passo, ef_subir_s, ef_descer_s
        self.af4_max, self.af4_passo = af4_max, af4_passo
        self.af4_subir_s, self.af4_descer_s, self.af42_limiar = af4_subir_s, af4_descer_s, af42_limiar
        self.af4_uso_min = af4_uso_min
        self.be_min, self.bulk_ativo_pps = be_min, bulk_ativo_pps
        self.media = {}                 # classe -> Mbit/s (média móvel exponencial)
        self.inst = {}                  # classe -> Mbit/s (último intervalo)
        self.pico = deque(maxlen=bulk_janela_pico)   # uso EF+AF4+BE nos últimos segundos
        self.conta = {}                 # contadores de persistência das condições
        self.ativos = {}                # cliente bulk -> segundos desde a última atividade

    # ------------------------------------------------------------- utilitários
    def _ewma(self, taxa: dict) -> None:
        self.inst = dict(taxa)
        self.pico.append(sum(taxa.get(c, 0) for c in ("ef", "af4", "be")))
        for c, v in taxa.items():
            self.media[c] = v if c not in self.media else self.alfa * v + (1 - self.alfa) * self.media[c]

    def _persiste(self, nome: str, cond: bool) -> int:
        self.conta[nome] = self.conta.get(nome, 0) + 1 if cond else 0
        return self.conta[nome]

    def folga(self) -> float:
        """O que sobra do scheduler depois de EF, AF4 e BE (média móvel)."""
        return max(0.0, TOTAL - sum(self.media.get(c, 0) for c in ("ef", "af4", "be")))

    def folga_pico(self) -> float:
        """Folga pelo pico do uso de EF+AF4+BE nos últimos segundos: sobe logo que as
        classes prioritárias pedem mais e só desce quando o pico sai da janela, o
        que dá a histerese do limite do bulk (sem oscilar com o tráfego web aos saltos)."""
        return max(0.0, TOTAL - max(self.pico, default=0.0))

    def clientes_bulk_ativos(self) -> int:
        return sum(1 for t in self.ativos.values() if t <= 3)

    def _be_para_caber(self, ef: float, af4: float) -> float:
        """Garantia BE que faz caber EF + AF4 + BE + LE em SOMA_GARANTIAS (None se nem com o mínimo)."""
        be = min(self.base.be, SOMA_GARANTIAS - ef - af4 - self.p.le)
        return round(be, 2) if be >= self.be_min - 1e-9 else None

    # ------------------------------------------------------------- decisão
    def passo(self, m: Medida) -> list:
        self._ewma(m.taxa)
        for cli, n in m.bulk_pacotes.items():
            ativo = n / m.dt >= self.bulk_ativo_pps if m.dt > 0 else False
            self.ativos[cli] = 0 if ativo else self.ativos.get(cli, 99) + 1
        alt = []
        alt += self._ef(m)
        alt += self._af4(m)
        alt += self._bulk()
        return alt

    def _ef(self, m: Medida) -> list:
        p, res = self.p, []
        sobe = self._persiste("ef_sobe", m.ef_descartes > 0)
        desce = self._persiste("ef_desce", self.media.get("ef", 0) < 0.5 * (p.ef - self.ef_passo))
        if sobe >= self.ef_subir_s and p.ef < self.ef_max:
            novo = round(min(self.ef_max, p.ef + self.ef_passo), 2)
            be = self._be_para_caber(novo, p.af4)
            cede = [] if be is not None else self._af4_cede(novo)
            if cede:
                be = self._be_para_caber(novo, p.af4)
            if be is not None:
                res += cede
                res.append(Alteracao("ef", p.ef, novo, f"o policer descartou VoIP em {sobe} s seguidos "
                                                       f"({m.ef_descartes} pacotes no último)"))
                p.ef = novo
                res += self._be(be)
                self.conta["ef_sobe"] = 0
        elif desce >= self.ef_descer_s and p.ef > self.base.ef:
            novo = round(max(self.base.ef, p.ef - self.ef_passo), 2)
            res.append(Alteracao("ef", p.ef, novo, f"VoIP a usar {self.media.get('ef', 0):.2f} Mbit/s "
                                                   f"há {desce} s"))
            p.ef = novo
            res += self._be(self._be_para_caber(p.ef, p.af4) or self.be_min)
            self.conta["ef_desce"] = 0
        return res

    def _af4_cede(self, ef: float) -> list:
        """O EF tem prioridade sobre o que o AF4 tem acima do contrato: baixa o AF4 só o
        necessário para o EF `ef` caber com a garantia BE mínima (nunca abaixo da base)."""
        p = self.p
        if p.af4 <= self.base.af4:
            return []
        cabe = SOMA_GARANTIAS - ef - p.le - self.be_min
        novo = round(max(self.base.af4, math.floor(cabe / self.af4_passo + 1e-9) * self.af4_passo), 2)
        if novo >= p.af4 or self._be_para_caber(ef, novo) is None:
            return []
        a = Alteracao("af4", p.af4, novo, f"cede ao EF ({ef:g} Mbit/s): o VoIP tem prioridade sobre o "
                                          "vídeo acima do contrato")
        p.af4 = novo
        self.conta["af4_sobe"] = 0
        return [a]

    def _af4(self, m: Medida) -> list:
        p, res = self.p, []
        total = m.af41_pacotes
        frac = m.af42_pacotes / total if total else 0.0
        uso = self.media.get("af4", 0)
        sobe = self._persiste("af4_sobe", frac > self.af42_limiar and uso >= self.af4_uso_min * p.af4)
        desce = self._persiste("af4_desce", frac == 0 and self.media.get("af4", 0) < p.af4 - 2 * self.af4_passo)
        if sobe >= self.af4_subir_s and p.af4 < self.af4_max:
            novo = round(min(self.af4_max, p.af4 + self.af4_passo), 2)
            be = self._be_para_caber(p.ef, novo)
            if be is not None:
                res.append(Alteracao("af4", p.af4, novo, f"vídeo a {uso:.2f} Mbit/s com {frac:.0%} "
                                                         f"remarcado AF42 há {sobe} s (pede mais do "
                                                         "que o contrato)"))
                p.af4 = novo
                res += self._be(be)
                self.conta["af4_sobe"] = 0
        elif desce >= self.af4_descer_s and p.af4 > self.base.af4:
            novo = round(max(self.base.af4, p.af4 - self.af4_passo), 2)
            res.append(Alteracao("af4", p.af4, novo, f"vídeo a usar {self.media.get('af4', 0):.2f} Mbit/s, "
                                                     f"sem excesso, há {desce} s"))
            p.af4 = novo
            res += self._be(self._be_para_caber(p.ef, p.af4) or self.be_min)
            self.conta["af4_desce"] = 0
        return res

    def _be(self, novo: float) -> list:
        if abs(novo - self.p.be) < 1e-9:
            return []
        a = Alteracao("be", self.p.be, novo, "garantia da web ajustada para a soma das garantias "
                                             f"caber em {SOMA_GARANTIAS} Mbit/s")
        self.p.be = novo
        return [a]

    def _bulk(self) -> list:
        p = self.p
        n = max(1, self.clientes_bulk_ativos())
        folga = self.folga_pico()
        alvo = max(self.base.bulk, min(self.bulk_max, round(0.9 * folga / n * 2) / 2))
        sobe = self._persiste("bulk_sobe", alvo >= p.bulk + 1.0)
        if alvo <= p.bulk - 0.5:          # desce já: as classes prioritárias pedem mais
            novo = alvo
        elif sobe >= self.bulk_subir_s:   # sobe aos poucos, depois de a folga se manter
            novo = min(alvo, p.bulk + self.bulk_passo)
            self.conta["bulk_sobe"] = 0
        else:
            return []
        a = Alteracao("bulk", p.bulk, novo, f"folga {folga:.1f} Mbit/s, {self.clientes_bulk_ativos()} "
                                            f"cliente(s) bulk ativo(s)")
        p.bulk = novo
        return [a]


class DetetorLimiar:
    """Confirma chaves acima do limiar em `janelas` medições seguidas."""

    def __init__(self, limiar: float, janelas: int = 2, reposicao: float = 0.5, esquecer: int = 3):
        self.limiar, self.janelas = limiar, janelas
        self.reposicao, self.esquecer = reposicao, esquecer
        self.acima = {}       # chave -> janelas seguidas acima
        self.abaixo = {}      # chave confirmada -> janelas seguidas abaixo da reposição
        self.confirmadas = set()

    def passo(self, valores: dict) -> set:
        """Devolve as chaves confirmadas NESTE passo (novas)."""
        novas = set()
        for k in set(valores) | set(self.acima) | self.confirmadas:
            v = valores.get(k, 0)
            if v > self.limiar:
                self.acima[k] = self.acima.get(k, 0) + 1
                self.abaixo.pop(k, None)
                if self.acima[k] >= self.janelas and k not in self.confirmadas:
                    self.confirmadas.add(k)
                    novas.add(k)
            else:
                self.acima.pop(k, None)
                if k in self.confirmadas and v < self.limiar * self.reposicao:
                    self.abaixo[k] = self.abaixo.get(k, 0) + 1
                    if self.abaixo[k] >= self.esquecer:
                        self.confirmadas.discard(k)
                        self.abaixo.pop(k, None)
        return novas

    def esquecer_chave(self, k) -> None:
        self.confirmadas.discard(k)
        self.acima.pop(k, None)
        self.abaixo.pop(k, None)
