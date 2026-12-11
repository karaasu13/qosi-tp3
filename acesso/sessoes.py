#!/usr/bin/env python3
"""
Gestor de sessões do controlo de acesso (plano de controlo da firewall).

Um cliente só passa na firewall depois de iniciar sessão no portal cativo
(acesso/portal.py, que corre no r2). O portal valida o pedido e chama este gestor
por um socket Unix; o gestor confere a password, cria a sessão e põe o par
MAC . IP do cliente no conjunto "autorizados" do nftables da VNF fw.

Uma sessão acaba por quatro razões:
  - logout no portal;
  - duração máxima (DURACAO desde o login ou a última renovação no portal);
  - inatividade: cada pacote do cliente renova o elemento no nftables; se o
    cliente ficar parado INATIVIDADE segundos, o próprio nftables apaga-o e o
    gestor dá a sessão por terminada (funciona mesmo com o gestor em baixo);
  - um novo login do mesmo utilizador noutro IP (no máximo MAX_POR_UTILIZADOR sessões).

Proteções: as passwords estão guardadas com Argon2id (19 MiB de memória, 2
iterações, paralelismo 1, sal aleatório de 16 bytes por password), o primeiro
algoritmo e a configuração mínima da OWASP (Password Storage Cheat Sheet), em
acesso/utilizadores.json; depois de TENTATIVAS falhadas num minuto, o IP fica
bloqueado durante BLOQUEIO segundos. Se a firewall for reiniciada (conjunto
vazio), o gestor volta a pôr lá as sessões ativas. As sessões ficam guardadas em
disco e sobrevivem a um reinício do gestor.

    sudo /opt/core/venv/bin/python acesso/sessoes.py servir
    sudo /opt/core/venv/bin/python acesso/sessoes.py utilizador adicionar NOME
    sudo /opt/core/venv/bin/python acesso/sessoes.py utilizador listar

Precisa do argon2-cffi no Python do CORE (o provision.sh instala-o; numa VM antiga,
qualquer alvo do make que use as sessões instala-o).
"""

import argparse
import getpass
import http.client
import ipaddress
import json
import os
import re
import secrets
import shlex
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "topologias"))

import eventos  # noqa: E402

SOCKET = eventos.DIR_RUN / "sessoes.sock"
ESTADO = eventos.DIR_RUN / "sessoes.json"
UTILIZADORES = Path(__file__).resolve().parent / "utilizadores.json"
REDE_CLIENTES = ipaddress.ip_network("10.0.0.0/24")
_ARGON2 = None


def argon2():
    """OWASP Password Storage Cheat Sheet: Argon2id, mínimo m = 19 MiB, t = 2, p = 1.

    Importado só aqui: o portal (no r2, com o Python do sistema) importa este módulo
    para falar com o gestor mas nunca vê passwords guardadas, por isso não precisa dele."""
    global _ARGON2
    if _ARGON2 is None:
        try:
            from argon2 import PasswordHasher
        except ImportError:
            raise SystemExit("falta o argon2-cffi: sudo /opt/core/venv/bin/pip install argon2-cffi")
        _ARGON2 = PasswordHasher(time_cost=2, memory_cost=19 * 1024, parallelism=1, hash_len=32, salt_len=16)
    return _ARGON2
RE_NOME = re.compile(r"^[a-z0-9_.-]{1,32}$")
RE_MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


class ErroAcesso(Exception):
    def __init__(self, codigo: int, msg: str):
        super().__init__(msg)
        self.codigo, self.msg = codigo, msg


# ------------------------------------------------------------------ utilizadores
class Utilizadores:
    """Credenciais em JSON: {"nome": {"hash": "$argon2id$v=19$m=19456,t=2,p=1$<sal>$<hash>"}}.

    A cadeia do Argon2 (formato PHC) leva o algoritmo, os parâmetros e o sal, por
    isso uma password guardada com parâmetros antigos continua a ser verificada e é
    refeita com os atuais no login seguinte (o que a OWASP chama "upgrading")."""

    def __init__(self, ficheiro: Path = UTILIZADORES):
        self.ficheiro = ficheiro
        self.dados = json.loads(ficheiro.read_text()) if ficheiro.exists() else {}
        # para não revelar se um nome existe: um nome desconhecido custa o mesmo tempo
        self._falso = argon2().hash(secrets.token_hex(16))

    def verificar(self, nome: str, password: str) -> bool:
        from argon2.exceptions import InvalidHashError, VerificationError
        u, a2 = self.dados.get(nome), argon2()
        try:
            a2.verify(u["hash"] if u else self._falso, password)
        except (VerificationError, InvalidHashError):
            return False
        if not u:
            return False
        if a2.check_needs_rehash(u["hash"]):
            u["hash"] = a2.hash(password)
            self.guardar()
        return True

    def adicionar(self, nome: str, password: str) -> None:
        if not RE_NOME.match(nome):
            raise ValueError("nome inválido (minúsculas, algarismos, '.', '_' ou '-', até 32)")
        if len(password) < 8:
            raise ValueError("a password tem de ter pelo menos 8 caracteres")
        self.dados[nome] = {"hash": argon2().hash(password)}
        self.guardar()

    def remover(self, nome: str) -> bool:
        if self.dados.pop(nome, None) is None:
            return False
        self.guardar()
        return True

    def guardar(self) -> None:
        self.ficheiro.write_text(json.dumps(self.dados, indent=2, sort_keys=True) + "\n")


# ------------------------------------------------------------------ nftables da fw
class FirewallSessoes:
    """Escreve e lê o conjunto "autorizados" do nftables da VNF fw.

    `prefixo` é o comando que corre algo dentro da VNF (por omissão `docker exec -i fw`)."""

    TABELA = "bridge fw"
    CONJUNTO = "autorizados"

    def __init__(self, prefixo: str = "docker exec -i fw"):
        self.prefixo = shlex.split(prefixo)

    def _nft(self, *args, entrada: str = None) -> tuple:
        r = subprocess.run(self.prefixo + ["nft", *args], input=entrada, text=True,
                           capture_output=True, timeout=10)
        return r.returncode, (r.stdout if r.returncode == 0 else r.stderr)

    def autorizar(self, mac: str, ip: str, timeout_s: int) -> None:
        """Põe (ou renova) MAC . IP com o timeout dado, numa só transação."""
        el = f"{{ {mac} . {ip} timeout {int(timeout_s)}s }}"
        chave = f"{{ {mac} . {ip} }}"
        t = f"{self.TABELA} {self.CONJUNTO}"
        rc, err = self._nft("-f", "-", entrada=(f"add element {t} {el}\n"
                                                f"delete element {t} {chave}\n"
                                                f"add element {t} {el}\n"))
        if rc:
            raise ErroAcesso(503, f"firewall indisponível: {err.strip()[:200]}")

    def revogar(self, mac: str, ip: str) -> None:
        self._nft("delete", "element", *self.TABELA.split(), self.CONJUNTO, f"{{ {mac} . {ip} }}")

    def elementos(self) -> tuple:
        """(handle do conjunto, {(mac, ip): segundos até expirar}); (None, {}) sem tabela."""
        rc, out = self._nft("-j", "list", "set", *self.TABELA.split(), self.CONJUNTO)
        if rc:
            return None, {}
        handle, res = None, {}
        for o in json.loads(out).get("nftables", []):
            s = o.get("set")
            if not s:
                continue
            handle = s.get("handle")
            for e in s.get("elem", []):
                el = e.get("elem", e)
                val = el.get("val", el) if isinstance(el, dict) else el
                mac, ip = val["concat"] if isinstance(val, dict) else (None, None)
                if mac:
                    res[(mac.lower(), ip)] = el.get("expires", 0) if isinstance(el, dict) else 0
        return handle, res


# ------------------------------------------------------------------ sessões
@dataclass
class Sessao:
    token: str
    utilizador: str
    ip: str
    mac: str
    inicio: float
    expira: float          # fim da duração máxima (renovável no portal)
    posta: float           # última vez que o gestor (re)pôs o elemento na fw

    def publica(self) -> dict:
        d = asdict(self)
        d.pop("token")
        d["restante_s"] = max(0, round(self.expira - time.time()))
        return d


class GestorSessoes:
    def __init__(self, fw: FirewallSessoes, utilizadores: Utilizadores, duracao: int = 900,
                 inatividade: int = 120, max_por_utilizador: int = 1, tentativas: int = 5,
                 janela: int = 60, bloqueio: int = 60, estado: Path = ESTADO):
        self.fw, self.u = fw, utilizadores
        self.duracao, self.inatividade = duracao, inatividade
        self.max_por_utilizador = max_por_utilizador
        self.tentativas, self.janela, self.bloqueio = tentativas, janela, bloqueio
        self.estado = estado
        self.sessoes = {}          # token -> Sessao
        self.falhas = {}           # ip -> deque de instantes de tentativas falhadas
        self.bloqueados = {}       # ip -> bloqueado até
        self._handle = None        # handle do conjunto na fw (None: ainda não visto)
        self._vista = {}           # (mac, ip) -> segundos que faltavam na última leitura
        self.intervalo = 1.0       # período da reconciliação (s)
        self._trinco = threading.RLock()
        self._carregar()

    # ------------------------------------------------------------- persistência
    def _carregar(self) -> None:
        if not self.estado.exists():
            return
        try:
            for d in json.loads(self.estado.read_text()):
                s = Sessao(**d)
                if s.expira > time.time():
                    self.sessoes[s.token] = s
        except (ValueError, TypeError):
            pass

    def _guardar(self) -> None:
        self.estado.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.estado.with_suffix(".tmp")
        tmp.write_text(json.dumps([asdict(s) for s in self.sessoes.values()]))
        os.chmod(tmp, 0o600)
        tmp.replace(self.estado)

    # ------------------------------------------------------------- validação
    @staticmethod
    def _validar(ip: str, mac: str = None) -> None:
        try:
            if ipaddress.ip_address(ip) not in REDE_CLIENTES:
                raise ErroAcesso(403, f"{ip} não está na rede dos clientes")
        except ValueError:
            raise ErroAcesso(400, "IP inválido") from None
        if mac is not None and not RE_MAC.match(mac):
            raise ErroAcesso(400, "MAC inválido (o portal não encontrou o cliente na tabela ARP)")

    def _por_token(self, token: str, ip: str) -> Sessao:
        s = self.sessoes.get(token or "")
        if not s or s.ip != ip:  # o token só vale no IP onde a sessão foi criada
            raise ErroAcesso(401, "sessão inexistente ou terminada")
        return s

    def _terminar(self, s: Sessao, motivo: str, revogar: bool = True) -> None:
        self.sessoes.pop(s.token, None)
        if revogar:
            self.fw.revogar(s.mac, s.ip)
        dur = round(time.time() - s.inicio)
        eventos.registar("sessoes", "sessao_terminada",
                         f"sessão de {s.utilizador} ({s.ip}) terminou: {motivo} (durou {dur} s)",
                         utilizador=s.utilizador, ip=s.ip, mac=s.mac, motivo=motivo, duracao_s=dur)

    # ------------------------------------------------------------- operações
    def login(self, utilizador: str, password: str, ip: str, mac: str) -> dict:
        mac = (mac or "").lower()
        self._validar(ip, mac)
        agora = time.time()
        with self._trinco:
            ate = self.bloqueados.get(ip, 0)
            if ate > agora:
                raise ErroAcesso(429, f"demasiadas tentativas falhadas; tenta daqui a {ate - agora:.0f} s")
        ok = RE_NOME.match(utilizador or "") and self.u.verificar(utilizador, password or "")
        with self._trinco:
            if not ok:
                f = self.falhas.setdefault(ip, deque())
                f.append(agora)
                while f and f[0] < agora - self.janela:
                    f.popleft()
                bloq = len(f) >= self.tentativas
                if bloq:
                    self.bloqueados[ip] = agora + self.bloqueio
                    f.clear()
                eventos.registar("sessoes", "login_falhado",
                                 f"login falhado de '{utilizador}' em {ip}"
                                 + (f"; IP bloqueado {self.bloqueio} s" if bloq else ""),
                                 utilizador=utilizador, ip=ip, bloqueado=bloq)
                raise ErroAcesso(429 if bloq else 401,
                                 "demasiadas tentativas falhadas" if bloq else "utilizador ou password errados")
            self.falhas.pop(ip, None)
            # uma sessão por IP; e no máximo N por utilizador (a mais antiga sai)
            for s in [s for s in self.sessoes.values() if s.ip == ip]:
                self._terminar(s, "novo login neste IP")
            minhas = sorted((s for s in self.sessoes.values() if s.utilizador == utilizador),
                            key=lambda s: s.inicio)
            while self.max_por_utilizador and len(minhas) >= self.max_por_utilizador:
                self._terminar(minhas.pop(0), f"o utilizador iniciou sessão noutro IP ({ip})")
            s = Sessao(secrets.token_urlsafe(24), utilizador, ip, mac, agora,
                       agora + self.duracao, agora)
            self.fw.autorizar(mac, ip, self.inatividade)
            self.sessoes[s.token] = s
            self._guardar()
        eventos.registar("sessoes", "sessao_iniciada",
                         f"{utilizador} iniciou sessão em {ip} ({mac})",
                         utilizador=utilizador, ip=ip, mac=mac)
        return {"token": s.token, "utilizador": utilizador, "expira_em_s": self.duracao,
                "inatividade_s": self.inatividade}

    def renovar(self, token: str, ip: str) -> dict:
        with self._trinco:
            s = self._por_token(token, ip)
            agora = time.time()
            s.expira, s.posta = agora + self.duracao, agora
            self.fw.autorizar(s.mac, s.ip, self.inatividade)
            self._guardar()
        return {"utilizador": s.utilizador, "expira_em_s": self.duracao}

    def logout(self, token: str, ip: str) -> dict:
        with self._trinco:
            s = self._por_token(token, ip)
            self._terminar(s, "logout")
            self._guardar()
        return {"ok": True}

    def terminar_ip(self, ip: str, motivo: str = "terminada pelo administrador") -> dict:
        with self._trinco:
            alvo = [s for s in self.sessoes.values() if s.ip == ip]
            for s in alvo:
                self._terminar(s, motivo)
            self._guardar()
        return {"terminadas": len(alvo)}

    def estado_ip(self, ip: str) -> dict:
        with self._trinco:
            for s in self.sessoes.values():
                if s.ip == ip:
                    return {"autenticado": True, **s.publica()}
        return {"autenticado": False, "ip": ip}

    def listar(self) -> list:
        with self._trinco:
            return [s.publica() for s in sorted(self.sessoes.values(), key=lambda s: s.inicio)]

    # ------------------------------------------------------------- manutenção
    def reconciliar(self) -> None:
        """Corre a cada segundo: duração máxima, inatividade e firewall reiniciada.

        Para distinguir um elemento que expirou por inatividade de um que desapareceu
        porque a firewall foi recarregada, guarda-se quanto faltava a cada elemento na
        leitura anterior: só conta como inatividade se estava mesmo a acabar."""
        agora = time.time()
        with self._trinco:
            mudou = False
            for s in [s for s in self.sessoes.values() if s.expira <= agora]:
                self._terminar(s, "duração máxima atingida")
                mudou = True
            handle, elems = self.fw.elementos()
            if handle is None:            # fw em modo transparente ou a reiniciar
                self._handle, self._vista = None, {}
            elif self._handle is None:    # primeira leitura ou a fw voltou: repõe tudo
                if self.sessoes:
                    eventos.registar("sessoes", "firewall_reposta",
                                     f"firewall com sessões ativas: a repor {len(self.sessoes)} sessão(ões)",
                                     sessoes=len(self.sessoes))
                self._repor_todas(elems, agora)
                self._handle = handle
                mudou = True
            else:
                repostas = 0
                for s in list(self.sessoes.values()):
                    chave = (s.mac, s.ip)
                    if chave in elems or agora - s.posta <= 2:
                        continue
                    faltava = self._vista.get(chave)
                    if faltava is not None and faltava <= self.intervalo + 2:
                        # o nftables apagou-o: o cliente ficou parado demasiado tempo
                        self._terminar(s, f"inatividade (> {self.inatividade} s sem tráfego)",
                                       revogar=False)
                    else:                 # apagado por fora (fw recarregada): volta a pôr
                        self.fw.autorizar(s.mac, s.ip, self.inatividade)
                        s.posta = agora
                        repostas += 1
                    mudou = True
                if repostas:
                    eventos.registar("sessoes", "firewall_reposta",
                                     f"a firewall perdeu {repostas} sessão(ões): repostas",
                                     sessoes=repostas)
                    _, elems = self.fw.elementos()
            self._vista = elems
            for ip in [ip for ip, ate in self.bloqueados.items() if ate <= agora]:
                del self.bloqueados[ip]
            if mudou:
                self._guardar()

    def _repor_todas(self, elems: dict, agora: float) -> None:
        for s in self.sessoes.values():
            self.fw.autorizar(s.mac, s.ip, self.inatividade)
            s.posta = agora
        for (mac, ip) in elems:   # elementos sem sessão (p. ex. de um gestor antigo)
            if not any(s.mac == mac and s.ip == ip for s in self.sessoes.values()):
                self.fw.revogar(mac, ip)


# ------------------------------------------------------------------ API (socket Unix)
class _ServidorUnix(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def servidor_api(gestor: GestorSessoes, caminho: Path = SOCKET):
    """Servidor HTTP no socket Unix `caminho` (só o root e o portal o usam)."""

    class Pedido(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def address_string(self):
            return "unix"

        def log_message(self, *a):
            pass

        def _json(self, codigo: int, corpo) -> None:
            dados = json.dumps(corpo, ensure_ascii=False).encode()
            self.send_response(codigo)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(dados)))
            self.end_headers()
            self.wfile.write(dados)

        def _corpo(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4096:
                raise ErroAcesso(413, "pedido demasiado grande")
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                raise ErroAcesso(400, "JSON inválido") from None

        def _tratar(self, metodo: str) -> None:
            try:
                rota = self.path.split("?")[0].rstrip("/")
                if metodo == "GET" and rota == "/sessoes":
                    return self._json(200, gestor.listar())
                if metodo == "GET" and rota == "/saude":
                    return self._json(200, {"ok": True, "sessoes": len(gestor.sessoes)})
                if metodo == "POST":
                    c = self._corpo()
                    if rota == "/login":
                        return self._json(200, gestor.login(c.get("utilizador"), c.get("password"),
                                                            c.get("ip"), c.get("mac")))
                    if rota == "/renovar":
                        return self._json(200, gestor.renovar(c.get("token"), c.get("ip")))
                    if rota == "/logout":
                        return self._json(200, gestor.logout(c.get("token"), c.get("ip")))
                    if rota == "/estado":
                        return self._json(200, gestor.estado_ip(c.get("ip")))
                    if rota == "/terminar":
                        return self._json(200, gestor.terminar_ip(c.get("ip"),
                                                                  c.get("motivo") or "terminada pelo administrador"))
                self._json(404, {"erro": "rota desconhecida"})
            except ErroAcesso as e:
                self._json(e.codigo, {"erro": e.msg})
            except Exception as e:  # noqa: BLE001
                self._json(500, {"erro": f"erro interno: {e}"})

        def do_GET(self):
            self._tratar("GET")

        def do_POST(self):
            self._tratar("POST")

    caminho.parent.mkdir(parents=True, exist_ok=True)
    if caminho.exists():
        caminho.unlink()
    srv = _ServidorUnix(str(caminho), Pedido)
    # o portal corre como root dentro do r2; mais ninguém precisa do socket
    os.chmod(caminho, 0o600)
    return srv


class _LigacaoUnix(http.client.HTTPConnection):
    def __init__(self, caminho, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self.caminho = str(caminho)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.caminho)


def pedir(rota: str, corpo: dict = None, caminho: Path = SOCKET) -> tuple:
    """Cliente da API: (código HTTP, JSON). Usado pelo portal, pelos testes e pelo controlador."""
    c = _LigacaoUnix(caminho)
    try:
        if corpo is None:
            c.request("GET", rota)
        else:
            c.request("POST", rota, body=json.dumps(corpo),
                      headers={"Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read() or b"{}")
    finally:
        c.close()


# ------------------------------------------------------------------ arranque
def arrancar(gestor: GestorSessoes, caminho: Path = SOCKET, intervalo: float = 1.0):
    """API e reconciliação em threads; devolve uma função que pára tudo."""
    gestor.intervalo = intervalo
    srv = servidor_api(gestor, caminho)
    parar = threading.Event()
    threading.Thread(target=srv.serve_forever, daemon=True, name="api-sessoes").start()

    def ciclo():
        while not parar.wait(intervalo):
            try:
                gestor.reconciliar()
            except Exception as e:  # noqa: BLE001
                print(f"sessões: erro na reconciliação: {e}", file=sys.stderr, flush=True)

    threading.Thread(target=ciclo, daemon=True, name="reconciliar-sessoes").start()

    def fim():
        parar.set()
        srv.shutdown()
        srv.server_close()
        Path(caminho).unlink(missing_ok=True)

    return fim


def main() -> int:
    ap = argparse.ArgumentParser(description="gestor de sessões do controlo de acesso")
    sub = ap.add_subparsers(dest="cmd")
    sv = sub.add_parser("servir", help="corre o gestor (por omissão)")
    sv.add_argument("--socket", type=Path, default=SOCKET)
    sv.add_argument("--duracao", type=int, default=900, help="duração máxima da sessão (s)")
    sv.add_argument("--inatividade", type=int, default=120, help="s sem tráfego até a sessão cair")
    sv.add_argument("--max-por-utilizador", type=int, default=1)
    sv.add_argument("--fw", default="docker exec -i fw",
                    help="prefixo para correr comandos na VNF fw")
    ut = sub.add_parser("utilizador", help="gere as credenciais")
    ut.add_argument("acao", choices=["adicionar", "remover", "listar"])
    ut.add_argument("nome", nargs="?")
    ut.add_argument("--password", help="(por omissão é pedida no terminal)")
    a = ap.parse_args()

    if a.cmd == "utilizador":
        u = Utilizadores()
        if a.acao == "listar":
            print("\n".join(sorted(u.dados)) or "(nenhum)")
        elif not a.nome:
            ap.error("falta o nome")
        elif a.acao == "remover":
            print("removido" if u.remover(a.nome) else "não existia")
        else:
            pw = a.password or getpass.getpass(f"password de {a.nome}: ")
            u.adicionar(a.nome, pw)
            print(f"{a.nome} guardado em {u.ficheiro.relative_to(RAIZ)}")
        return 0

    if a.cmd is None:
        a = sv.parse_args([])
    gestor = GestorSessoes(FirewallSessoes(a.fw), Utilizadores(), a.duracao, a.inatividade,
                           a.max_por_utilizador)
    fim = arrancar(gestor, a.socket)
    print(f"gestor de sessões em {a.socket} (duração {a.duracao} s, inatividade {a.inatividade} s, "
          f"{len(gestor.u.dados)} utilizadores, {len(gestor.sessoes)} sessões recuperadas)", flush=True)
    parar = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: parar.set())
    parar.wait()
    fim()
    print("gestor de sessões parado (as sessões ficam guardadas)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
