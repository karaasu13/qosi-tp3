#!/usr/bin/env python3
"""
Teste do controlo de acesso com autenticação (firewall com sessões + portal cativo).

Põe a cadeia em modo C2 com a firewall em modo AUTENTICACAO=1, arranca o portal
no r2 e o gestor de sessões neste processo (com tempos curtos, para o teste ser
rápido) e verifica, com tráfego real:

  1. sem sessão, um cliente não chega aos servidores, mas chega ao portal (HTTPS);
  2. password errada é recusada; a certa abre a sessão (MAC . IP na firewall);
  3. um IP com sessão usado por outra máquina (MAC diferente) é bloqueado;
  4. um host externo continua sem chegar a um cliente autenticado;
  5. logout corta também as ligações já abertas;
  6. a sessão cai por inatividade e pela duração máxima; renovar mantém-na;
  7. um utilizador só tem uma sessão; 5 passwords erradas bloqueiam o IP;
  8. se a firewall for recarregada, o gestor repõe as sessões.

    sudo /opt/core/venv/bin/python testes/acesso.py
"""

import os

os.environ.setdefault("GRPC_VERBOSITY", "ERROR")  # sem avisos GOAWAY/ping_timeout do gRPC

import re
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
for d in ("topologias", "testes", "acesso"):
    sys.path.insert(0, str(RAIZ / d))

from core.api.grpc import client  # noqa: E402

import contadores as cnt  # noqa: E402
import eventos  # noqa: E402
import sessoes  # noqa: E402
import topologia as topo  # noqa: E402
import trafego  # noqa: E402

TMP = Path("/tmp/qosi_acesso")
IP = {**trafego.IP, "atacante": "10.1.9.66", **{c: f"10.0.0.{h}" for c, h in topo.CLIENTES.items()}}
DURACAO, INATIVIDADE = 20, 8          # tempos curtos só para o teste
CLI = f"python3 {RAIZ}/acesso/cliente.py"


class Teste:
    def __init__(self, core):
        self.core = core
        self.nos = trafego.Nos(core)
        self.res = []

    def ok(self, nome, cond, info=""):
        self.res.append((nome, bool(cond), info))
        print(f"  [{'OK' if cond else 'FALHOU':^6}] {nome}" + (f"  ({info})" if info else ""), flush=True)

    def rc(self, no, c) -> tuple:
        return self.core.node_command(topo.SESSAO, topo.N[no], c, wait=True, shell=True)

    def ex(self, vnf, c):
        return self.nos.cmd(vnf, c)

    def passa(self, no, destino="srv-web") -> bool:
        return self.rc(no, f"ping -c 2 -W 1 -i 0.3 {IP[destino]}")[0] == 0

    def http(self, no) -> bool:
        return self.rc(no, f"curl -s -m 4 -o /dev/null http://{IP['srv-web']}/obj.bin")[0] == 0

    def login(self, no, u=None, pw=None) -> tuple:
        u0, pw0 = topo.CREDENCIAIS[no]
        rc, out = self.rc(no, f"{CLI} login -u {u or u0} -p '{pw or pw0}'")
        return rc, out.strip()  # em caso de erro o CORE só devolve o stderr, onde o cliente escreve

    def mac(self, no) -> str:
        return self.rc(no, "cat /sys/class/net/eth0/address")[1].strip().lower()

    def fw(self) -> dict:
        return cnt.firewall(self.ex)

    def autorizados(self) -> set:
        return {(m.lower(), ip) for m, ip, _ in cnt.conjunto(self.ex, "autorizados")}

    def sessao_terminou(self, desde, ip, motivo) -> bool:
        return any(e["tipo"] == "sessao_terminada" and e.get("ip") == ip and motivo in e["motivo"]
                   for e in eventos.ler(desde, "sessoes"))

    # -------------------------------------------------------------------- testes
    def sem_sessao(self):
        antes = self.fw()
        self.ok("sem sessão: cliente não chega ao servidor (ping)", not self.passa("cli-web"))
        self.ok("sem sessão: cliente não chega ao servidor (HTTP)", not self.http("cli-web"))
        rc, out = self.rc("cli-web", f"curl -s -m 4 -o /dev/null -w '%{{http_code}}' "
                                     f"--cacert /tmp/qosi/portal.crt https://{topo.PORTAL[0]}:{topo.PORTAL[1]}/")
        self.ok("sem sessão: o portal responde em HTTPS (certificado verificado)",
                rc == 0 and out.strip() == "200", f"HTTP {out.strip()}")
        d = cnt.diferenca(self.fw(), antes)
        self.ok("sem sessão: contadores sem_sessao e portal a subir",
                d.get("sem_sessao", 0) > 0 and d.get("portal", 0) > 0,
                f"sem_sessao={d.get('sem_sessao')}, portal={d.get('portal')}")

    def login_ok(self):
        rc, out = self.login("cli-web", pw="errada123")
        self.ok("password errada recusada", rc != 0 and "errados" in out, out)
        rc, out = self.login("cli-web")
        self.ok("login certo aceite", rc == 0, out)
        par = (self.mac("cli-web"), IP["cli-web"])
        self.ok("sessão na firewall é o par MAC . IP do cliente", par in self.autorizados(),
                f"{par[0]} . {par[1]}")
        self.ok("com sessão: cliente chega ao servidor (ping e HTTP)",
                self.passa("cli-web") and self.http("cli-web"))

    def falsificado(self):
        """cli-bulk2 (sem sessão) manda pacotes com o IP do cli-web, que tem sessão."""
        r2_mac = self.rc("r2", "cat /sys/class/net/eth1/address")[1].strip()
        cap = TMP / "falsificado.txt"
        cap.unlink(missing_ok=True)
        self.nos.fundo("srv-web", f"timeout 6 tcpdump -l -nn -c 5 -i eth0 udp and dst port 9999 > {cap} 2>&1")
        time.sleep(1.2)
        antes = self.fw()
        envio = ("python3 -c \"from scapy.all import Ether,IP,UDP,sendp;"
                 f"sendp(Ether(dst='{r2_mac}')/IP(src='{IP['cli-web']}',dst='{IP['srv-web']}')"
                 "/UDP(sport=4444,dport=9999)/(b'x'*100),iface='eth0',count=10,verbose=0)\"")
        self.rc("cli-bulk2", envio)
        time.sleep(1.5)
        chegaram = len(re.findall(r"UDP, length", cap.read_text() if cap.exists() else ""))
        d = cnt.diferenca(self.fw(), antes)
        self.ok("IP de um cliente com sessão, mas com outro MAC, é bloqueado",
                chegaram == 0 and d.get("sem_sessao", 0) >= 10,
                f"chegaram ao servidor: {chegaram}, sem_sessao +{d.get('sem_sessao')}")
        self.ok("o cliente verdadeiro continua a passar", self.passa("cli-web"))

    def externo(self):
        antes = self.fw()
        self.ok("host externo não chega a um cliente autenticado",
                not self.passa("atacante", "cli-web"))
        d = cnt.diferenca(self.fw(), antes)
        self.ok("… e conta como bloqueado", d.get("bloqueados", 0) > 0, f"bloqueados +{d.get('bloqueados')}")

    def logout_corta(self):
        """Download TCP a correr (iperf3 -R); a meio, logout: os dados deixam de chegar."""
        f = TMP / "logout_iperf.txt"
        f.unlink(missing_ok=True)
        antes = self.fw()
        self.nos.fundo("cli-web", f"iperf3 -c {IP['srv-video']} -p 5201 -R -t 9 -i 1 --forceflush > {f} 2>&1")
        time.sleep(4)
        rc, out = self.rc("cli-web", f"{CLI} logout")
        time.sleep(6)
        self.nos.matar("cli-web", "iperf3")
        dif = cnt.diferenca(self.fw(), antes)
        # linhas de intervalo do cliente: "[  5]   3.00-4.00   sec  1.10 MBytes  9.23 Mbits/sec"
        mbps = []
        for ln in (f.read_text() if f.exists() else "").splitlines():
            m = re.search(r"([\d.]+)-([\d.]+)\s+sec\s+\S+ \S?Bytes\s+([\d.]+) (\S?)bits/sec\s*$", ln)
            if m:
                fator = {"G": 1000, "M": 1, "K": 1e-3, "": 1e-6}.get(m.group(4), 0)
                mbps.append(round(float(m.group(3)) * fator, 2))
        cortado = len(mbps) >= 6 and min(mbps[:3]) > 0.5 and max(mbps[5:]) < 0.1
        self.ok("logout termina a sessão",
                rc == 0 and (self.mac("cli-web"), IP["cli-web"]) not in self.autorizados(), out.strip())
        self.ok("ligação TCP já aberta é cortada no logout",
                cortado and dif.get("sessao_terminada", 0) > 0,
                f"Mbit/s em cada segundo: {mbps}; sessao_terminada +{dif.get('sessao_terminada')}")
        self.ok("depois do logout o cliente volta a estar bloqueado", not self.passa("cli-web"))

    def tempos(self):
        """Em paralelo: inatividade (cli-video parado), duração máxima (cli-bulk1 com
        tráfego, sem renovar) e renovação (cli-voip com o cliente a renovar)."""
        t0 = time.time()
        self.login("cli-video")
        self.login("cli-bulk1")
        topo.matar(self.core, "cli-voip", "[a]cesso/cliente.py")
        self.rc("cli-voip", f"nohup {CLI} login -u voip -p qosi-voip "
                            f"--manter --intervalo 5 > {TMP}/voip-manter.log 2>&1 &")
        # tráfego contínuo nos dois que não devem cair por inatividade
        for no in ("cli-bulk1", "cli-voip"):
            self.nos.fundo(no, f"ping -i 0.5 -w {DURACAO + 6} {IP['srv-voip']}")
        time.sleep(INATIVIDADE + 4)
        self.ok(f"sessão cai por inatividade (> {INATIVIDADE} s parado)",
                not self.passa("cli-video") and self.sessao_terminou(t0, IP["cli-video"], "inatividade"))
        time.sleep(max(0, t0 + DURACAO + 3 - time.time()))
        self.ok(f"sessão cai na duração máxima ({DURACAO} s), mesmo com tráfego",
                not self.passa("cli-bulk1", "srv-voip")
                and self.sessao_terminou(t0, IP["cli-bulk1"], "duração máxima"))
        self.ok("renovar no portal mantém a sessão para lá da duração máxima",
                self.passa("cli-voip", "srv-voip"))
        for no in ("cli-bulk1", "cli-voip"):
            self.nos.matar(no, "ping")
        topo.matar(self.core, "cli-voip", "[a]cesso/cliente.py")
        self.rc("cli-voip", f"{CLI} logout")

    def uma_sessao(self):
        t0 = time.time()
        self.login("cli-web")
        rc, _ = self.login("cli-bulk3", "web", "qosi-web")
        self.ok("um utilizador, uma sessão: login noutro IP termina a anterior",
                rc == 0 and not self.passa("cli-web") and self.passa("cli-bulk3")
                and self.sessao_terminou(t0, IP["cli-web"], "noutro IP"))
        self.rc("cli-bulk3", f"{CLI} logout")

    def forca_bruta(self):
        cods = [self.login("cli-bulk3", "bulk3", f"errada-{k}")[1] for k in range(5)]
        rc, out = self.login("cli-bulk3")  # já com a password certa
        self.ok("5 passwords erradas bloqueiam o IP (mesmo com a certa a seguir)",
                rc != 0 and "tentativas" in out and "tentativas" in cods[-1], out)

    def recarregar_fw(self):
        t0 = time.time()
        self.login("cli-web")
        self.ex("fw", f"AUTENTICACAO=1 PORTAL={topo.PORTAL[0]} PORTA_PORTAL={topo.PORTAL[1]} "
                      f"INATIVIDADE={INATIVIDADE}s vnf-firewall")
        time.sleep(3)
        reposta = any(e["tipo"] == "firewall_reposta" for e in eventos.ler(t0, "sessoes"))
        self.ok("firewall recarregada: o gestor repõe as sessões ativas",
                reposta and self.passa("cli-web"))


def main() -> int:
    core = client.CoreGrpcClient()
    core.connect()
    if not topo.sessao_completa(core):
        print("A topologia não está ligada (ou ficou incompleta): corre 'make topologia'.")
        return 1
    TMP.mkdir(exist_ok=True)
    os.environ["QOSI_EVENTOS_ECRA"] = "0"  # os eventos ficam só no ficheiro
    t = Teste(core)
    estado = TMP / "sessoes.json"
    estado.unlink(missing_ok=True)
    gestor = sessoes.GestorSessoes(sessoes.FirewallSessoes(), sessoes.Utilizadores(), DURACAO,
                                   INATIVIDADE, estado=estado)
    fim = None
    try:
        topo.configurar_gargalo("C0")
        topo.aplicar_modo(core, "cadeia", autenticacao=True,
                          env={"fw": {"INATIVIDADE": f"{INATIVIDADE}s"}})
        trafego.preparar_servidores(t.nos, _dir_srv())
        fim = sessoes.arrancar(gestor)
        topo.iniciar_portal(core)
        for no in topo.CLIENTES:  # restos de testes anteriores
            topo.matar(core, no, "[a]cesso/cliente.py")
            t.rc(no, f"rm -f /tmp/qosi/cliente-{IP[no]}.json")
        passos = [t.sem_sessao, t.login_ok, t.falsificado, t.externo, t.logout_corta,
                  t.tempos, t.uma_sessao, t.forca_bruta, t.recarregar_fw]
        for p in passos:
            try:
                p()
            except Exception as e:  # noqa: BLE001
                t.ok(f"{getattr(p, '__name__', 'passo')}: erro a correr o teste", False, str(e)[:200])
    finally:
        for no in topo.CLIENTES:
            topo.matar(core, no, "[a]cesso/cliente.py")
        topo.parar_portal(core)
        if fim:
            fim()
        topo.aplicar_modo(core, "transparente")
    tudo = all(ok for _, ok, _ in t.res)
    print(f"\nACESSO: {'OK' if tudo else 'FALHOU'} ({sum(ok for _, ok, _ in t.res)}/{len(t.res)})")
    return 0 if tudo else 1


def _dir_srv() -> Path:
    d = TMP / f"srv-{int(time.time())}"
    d.mkdir(parents=True)
    return d


if __name__ == "__main__":
    sys.exit(main())
