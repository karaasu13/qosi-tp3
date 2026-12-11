#!/usr/bin/env python3
"""
Cliente do portal cativo: corre dentro de um nó cliente do CORE.

    python3 acesso/cliente.py login -u voip -p 'qosi-voip-2026'           # inicia sessão
    python3 acesso/cliente.py login -u voip -p ... --manter                # e vai renovando
    python3 acesso/cliente.py estado
    python3 acesso/cliente.py logout

O token fica em /tmp/qosi/cliente-<ip>.json. Com --manter, o processo fica a
renovar a sessão a cada --intervalo segundos (como a janela de um portal deixada
aberta) e volta a iniciar sessão se ela tiver caído.

Códigos de saída: 0 ok, 1 recusado pelo portal (credenciais, bloqueio...), 2 sem
ligação ao portal.
"""

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DIR_RUN = Path("/tmp/qosi")
CERT = DIR_RUN / "portal.crt"


class Portal:
    def __init__(self, endereco: str = "10.0.0.1:8443", cert: Path = CERT, timeout: float = 5):
        self.base = f"https://{endereco}"
        self.host = endereco.split(":")[0]
        self.timeout = timeout
        self.ctx = ssl.create_default_context(cafile=str(cert))
        # o portal está na rede local: nunca passar por um proxy do ambiente
        self.abrir = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                 urllib.request.HTTPSHandler(context=self.ctx)).open

    def meu_ip(self) -> str:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((self.host, 9))
            return s.getsockname()[0]
        finally:
            s.close()

    def pedido(self, rota: str, corpo: dict = None) -> tuple:
        dados = json.dumps(corpo).encode() if corpo is not None else None
        req = urllib.request.Request(self.base + rota, data=dados, method="POST" if dados else "GET",
                                     headers={"Content-Type": "application/json",
                                              "Accept": "application/json"})
        try:
            with self.abrir(req, timeout=self.timeout) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {"erro": str(e)}

    def ficheiro(self) -> Path:
        return DIR_RUN / f"cliente-{self.meu_ip()}.json"

    def login(self, utilizador: str, password: str) -> tuple:
        cod, r = self.pedido("/login", {"utilizador": utilizador, "password": password})
        if cod == 200:
            DIR_RUN.mkdir(parents=True, exist_ok=True)
            self.ficheiro().write_text(json.dumps({"token": r["token"], "utilizador": utilizador,
                                                   "inicio": time.time()}))
        return cod, r

    def token(self) -> str:
        f = self.ficheiro()
        return json.loads(f.read_text())["token"] if f.exists() else ""

    def renovar(self) -> tuple:
        return self.pedido("/renovar", {"token": self.token()})

    def logout(self) -> tuple:
        cod, r = self.pedido("/logout", {"token": self.token()})
        self.ficheiro().unlink(missing_ok=True)
        return cod, r

    def estado(self) -> tuple:
        return self.pedido("/estado")


def manter(p: Portal, utilizador: str, password: str, intervalo: float) -> None:
    """Renova para sempre; se a sessão caiu (inatividade, outro login...), volta a entrar."""
    while True:
        time.sleep(intervalo)
        try:
            cod, r = p.renovar()
            if cod == 401:
                cod, r = p.login(utilizador, password)
                print(f"{time.strftime('%H:%M:%S')} sessão tinha caído; novo login: {cod} {r.get('erro', '')}",
                      flush=True)
        except OSError as e:
            print(f"{time.strftime('%H:%M:%S')} portal inacessível: {e}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="cliente do portal cativo")
    ap.add_argument("acao", choices=["login", "logout", "estado", "renovar"])
    ap.add_argument("-u", "--utilizador")
    ap.add_argument("-p", "--password")
    ap.add_argument("--portal", default="10.0.0.1:8443")
    ap.add_argument("--cert", type=Path, default=CERT)
    ap.add_argument("--manter", action="store_true", help="fica a renovar a sessão")
    ap.add_argument("--intervalo", type=float, default=60)
    a = ap.parse_args()
    p = Portal(a.portal, a.cert)
    try:
        if a.acao == "login":
            if not (a.utilizador and a.password):
                ap.error("login precisa de -u e -p")
            cod, r = p.login(a.utilizador, a.password)
        elif a.acao == "logout":
            cod, r = p.logout()
        elif a.acao == "renovar":
            cod, r = p.renovar()
        else:
            cod, r = p.estado()
    except (OSError, ssl.SSLError) as e:
        print(f"sem ligação ao portal: {e}", file=sys.stderr)
        return 2
    # resposta no stdout se correu bem, no stderr se o portal recusou
    print(json.dumps({k: v for k, v in r.items() if k != "token"}, ensure_ascii=False),
          file=sys.stdout if cod == 200 else sys.stderr)
    if cod != 200:
        return 1
    if a.acao == "login" and a.manter:
        manter(p, a.utilizador, a.password, a.intervalo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
