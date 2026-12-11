#!/usr/bin/env python3
"""
Portal cativo do controlo de acesso. Corre no r2 (o gateway dos clientes, 10.0.0.1)
em HTTPS e é o único serviço a que um cliente sem sessão consegue chegar.

O portal não decide nada: descobre o IP do cliente (pela ligação) e o MAC (pela
tabela ARP do r2, que está na mesma rede L2 dos clientes) e passa o pedido ao
gestor de sessões (acesso/sessoes.py) pelo socket Unix. O IP e o MAC nunca vêm
do cliente, por isso um cliente não consegue abrir sessão em nome de outro.

  GET  /          página de login (formulário)
  POST /login     utilizador + password (formulário ou JSON) -> token da sessão
  POST /renovar   token -> renova a duração da sessão
  POST /logout    token -> termina a sessão
  GET  /estado    sessão deste IP

O certificado é auto-assinado (CN e SAN = IP do portal) e é criado no primeiro
arranque em /tmp/qosi/portal.crt; os clientes confiam nele com --cacert.

    python3 acesso/portal.py --ip 10.0.0.1 --porta 8443      # dentro do r2
"""

import argparse
import html
import json
import ssl
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "acesso"))
sys.path.insert(0, str(RAIZ / "topologias"))

import eventos  # noqa: E402
import sessoes  # noqa: E402

CERT = eventos.DIR_RUN / "portal.crt"
CHAVE = eventos.DIR_RUN / "portal.key"

PAGINA = """<!DOCTYPE html>
<html lang="pt"><head><meta charset="utf-8"><title>Acesso à rede</title>
<style>
 body {{ font-family: system-ui, sans-serif; background: #f4f5f7; display: grid;
        place-items: center; min-height: 100vh; margin: 0; }}
 form, .caixa {{ background: #fff; padding: 2rem 2.5rem; border-radius: 10px;
        box-shadow: 0 2px 12px #0002; width: 20rem; }}
 h1 {{ font-size: 1.2rem; margin-top: 0; }}
 label {{ display: block; margin: .8rem 0 .2rem; font-size: .9rem; }}
 input {{ width: 100%; padding: .5rem; box-sizing: border-box; }}
 button {{ margin-top: 1.2rem; width: 100%; padding: .6rem; }}
 .msg {{ color: #b00020; font-size: .9rem; }}
 .ok {{ color: #0a7d32; }}
</style></head><body>{corpo}</body></html>"""

FORM = """<form method="post" action="/login">
 <h1>Acesso à rede — QoSI TP3</h1>
 <p>O teu dispositivo ({ip}) ainda não tem sessão iniciada.</p>
 <p class="msg">{msg}</p>
 <label>Utilizador <input name="utilizador" autocomplete="username" required></label>
 <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
 <button>Entrar</button>
</form>"""


def mac_de(ip: str) -> str:
    """MAC do cliente na tabela ARP do r2 ('' se não houver entrada completa)."""
    try:
        for ln in Path("/proc/net/arp").read_text().splitlines()[1:]:
            c = ln.split()
            # IP, tipo HW, flags (0x2 = completa), MAC, máscara, interface
            if len(c) >= 4 and c[0] == ip and int(c[2], 16) & 0x2:
                return c[3].lower()
    except OSError:
        pass
    return ""


def gerar_certificado(ip: str) -> None:
    if CERT.exists() and CHAVE.exists():
        return
    CERT.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60",
                    "-keyout", str(CHAVE), "-out", str(CERT), "-subj", f"/CN={ip}",
                    "-addext", f"subjectAltName=IP:{ip}"],
                   check=True, capture_output=True)
    CHAVE.chmod(0o600)


def criar_servidor(ip: str, porta: int, api: Path) -> ThreadingHTTPServer:
    class Pedido(BaseHTTPRequestHandler):
        server_version = "portal-qosi"
        sys_version = ""

        def log_message(self, fmt, *a):
            pass

        def setup(self):
            # o aperto de mão TLS é feito aqui, na thread do pedido, com prazo: um
            # cliente que abra a ligação e não diga nada não prende o servidor
            self.request.settimeout(10)
            self.request.do_handshake()
            super().setup()

        def _enviar(self, codigo: int, corpo: bytes, tipo: str) -> None:
            self.send_response(codigo)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(corpo)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(corpo)

        def _quer_json(self) -> bool:
            return "json" in (self.headers.get("Accept", "") + self.headers.get("Content-Type", ""))

        def _responder(self, codigo: int, dados: dict, html_ok: str = None) -> None:
            if self._quer_json():
                return self._enviar(codigo, json.dumps(dados, ensure_ascii=False).encode(),
                                    "application/json")
            if codigo == 200 and html_ok:
                corpo = f'<div class="caixa"><h1 class="ok">{html_ok}</h1></div>'
            else:
                corpo = FORM.format(ip=html.escape(self.client_address[0]),
                                    msg=html.escape(dados.get("erro", "")))
            self._enviar(codigo, PAGINA.format(corpo=corpo).encode(), "text/html; charset=utf-8")

        def _campos(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4096:
                return {}
            bruto = self.rfile.read(n).decode(errors="replace")
            if "json" in self.headers.get("Content-Type", ""):
                try:
                    return json.loads(bruto or "{}")
                except ValueError:
                    return {}
            return {k: v[0] for k, v in parse_qs(bruto).items()}

        def _api(self, rota: str, corpo: dict) -> tuple:
            try:
                return sessoes.pedir(rota, corpo, api)
            except OSError:
                return 503, {"erro": "gestor de sessões indisponível"}

        def do_GET(self):
            ip = self.client_address[0]
            rota = self.path.split("?")[0].rstrip("/")
            if rota == "/estado":
                return self._responder(*self._api("/estado", {"ip": ip}))
            if rota in ("", "/index.html"):
                return self._responder(200, {"ip": ip})
            self._enviar(404, b"", "text/plain")

        def do_POST(self):
            ip = self.client_address[0]
            rota = self.path.split("?")[0].rstrip("/")
            c = self._campos()
            if rota == "/login":
                mac = mac_de(ip)
                if not mac:  # sem entrada ARP: o r2 ainda não viu o cliente (raro)
                    subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True)
                    mac = mac_de(ip)
                cod, r = self._api("/login", {"utilizador": c.get("utilizador", ""),
                                              "password": c.get("password", ""),
                                              "ip": ip, "mac": mac})
                return self._responder(cod, r, f"Sessão iniciada como {html.escape(c.get('utilizador', ''))}")
            if rota in ("/renovar", "/logout"):
                cod, r = self._api(rota, {"token": c.get("token", ""), "ip": ip})
                return self._responder(cod, r, "Sessão terminada" if rota == "/logout" else "Sessão renovada")
            self._enviar(404, b"", "text/plain")

    class Servidor(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            pass  # ligações TLS falhadas ou cortadas a meio não interessam

    srv = Servidor((ip, porta), Pedido)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, CHAVE)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv


def main() -> int:
    ap = argparse.ArgumentParser(description="portal cativo (corre no r2)")
    ap.add_argument("--ip", default="10.0.0.1")
    ap.add_argument("--porta", type=int, default=8443)
    ap.add_argument("--api", type=Path, default=sessoes.SOCKET, help="socket do gestor de sessões")
    a = ap.parse_args()
    gerar_certificado(a.ip)
    srv = criar_servidor(a.ip, a.porta, a.api)
    print(f"portal em https://{a.ip}:{a.porta}/ ({time.strftime('%H:%M:%S')})", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
