#!/usr/bin/env python3
"""
Testes unitários da política do controlador e do coletor sFlow (não precisam da VM).

    python3 -m unittest testes/test_controlador.py -v
"""

import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "controlador"))

from politica import SOMA_GARANTIAS, DetetorLimiar, Medida, PoliticaQoS  # noqa: E402
from sflow import Amostra, ColetorSFlow, interpretar  # noqa: E402


def medida(ef=0.08, af4=0.0, be=0.0, le=0.0, ef_desc=0, af41=0, af42=0, bulk=None):
    return Medida(dt=1.0, taxa={"ef": ef, "af4": af4, "be": be, "le": le}, ef_descartes=ef_desc,
                  af41_pacotes=af41, af42_pacotes=af42, bulk_pacotes=bulk or {})


def correr(pol, m, n):
    alts = []
    for _ in range(n):
        alts += pol.passo(m)
    return alts


def soma_garantias(p):
    return p.ef + p.af4 + p.be + p.le


class Bulk(unittest.TestCase):
    def test_sobe_com_folga_e_desce_logo(self):
        pol = PoliticaQoS()
        so_bulk = medida(le=3.0, bulk={"cli-bulk1": 250, "cli-bulk2": 0, "cli-bulk3": 0})
        correr(pol, so_bulk, 20)
        self.assertGreaterEqual(pol.p.bulk, 8.0, "um cliente bulk sozinho deve poder usar a ligação")
        self.assertLessEqual(pol.p.bulk, 9.5)
        # chega o vídeo e a web: desce num só passo
        com_video = medida(af4=4.0, be=1.6, le=3.0, bulk={"cli-bulk1": 250})
        correr(pol, com_video, 2)
        self.assertLessEqual(pol.p.bulk, 4.0)
        self.assertGreaterEqual(pol.p.bulk, 3.0, "nunca abaixo do contrato da C2")

    def test_sobe_aos_poucos(self):
        pol = PoliticaQoS()
        m = medida(le=3.0, bulk={"cli-bulk1": 250})
        vistos = [pol.p.bulk]
        for _ in range(8):
            pol.passo(m)
            vistos.append(pol.p.bulk)
        saltos = [b - a for a, b in zip(vistos, vistos[1:]) if b != a]
        self.assertTrue(saltos and max(saltos) <= 1.0, f"subidas: {saltos}")

    def test_tres_clientes_ficam_no_contrato(self):
        pol = PoliticaQoS()
        m = medida(af4=4.0, be=1.6, le=3.5, bulk={f"cli-bulk{k}": 200 for k in (1, 2, 3)})
        self.assertEqual(correr(pol, m, 15), [])
        self.assertEqual(pol.p.bulk, 3.0)

    def test_estavel_nao_oscila(self):
        pol = PoliticaQoS()
        m = medida(le=3.0, bulk={"cli-bulk1": 250})
        correr(pol, m, 30)
        self.assertEqual(correr(pol, medida(le=pol.p.bulk, bulk={"cli-bulk1": 250}), 30), [])


class EF(unittest.TestCase):
    def test_sobe_com_descartes_e_volta(self):
        pol = PoliticaQoS()
        correr(pol, medida(ef=1.0, ef_desc=40), 12)
        self.assertEqual(pol.p.ef, 2.0)
        self.assertLessEqual(soma_garantias(pol.p), SOMA_GARANTIAS + 1e-9)
        self.assertGreaterEqual(pol.p.be, 1.0)
        correr(pol, medida(ef=0.08), 60)
        self.assertEqual(pol.p.ef, 1.0)
        self.assertEqual(pol.p.be, 2.0, "a garantia da web volta ao valor da C2")

    def test_um_descarte_isolado_nao_chega(self):
        pol = PoliticaQoS()
        pol.passo(medida(ef=0.9, ef_desc=3))
        pol.passo(medida(ef=0.9))
        pol.passo(medida(ef=0.9, ef_desc=3))
        self.assertEqual(pol.p.ef, 1.0)

    def test_prioridade_sobre_o_af4_acima_do_contrato(self):
        """Com o AF4 no máximo que cabe (vídeo acabado de passar), o VoIP não espera que
        ele desça sozinho (10 s por cada passo)."""
        pol = PoliticaQoS()
        correr(pol, medida(af4=7.0, af41=600, af42=120), 40)
        self.assertEqual(pol.p.af4, 6.5, "9 - 1 (EF) - 0,5 (LE) - 1 (BE mínimo)")
        alts = correr(pol, medida(ef=1.0, af4=0.0, ef_desc=40), pol.ef_subir_s)
        self.assertGreater(pol.p.ef, 1.0, "o EF sobe logo, sem esperar que o AF4 desça sozinho")
        cedeu = [a for a in alts if a.parametro == "af4" and a.depois < a.antes]
        self.assertTrue(cedeu and "cede ao EF" in cedeu[0].motivo)
        correr(pol, medida(ef=1.0, af4=0.0, ef_desc=40), 10)
        self.assertEqual(pol.p.ef, 2.0)
        self.assertGreaterEqual(pol.p.af4, 5.0, "o AF4 nunca fica abaixo do contrato")
        self.assertGreaterEqual(pol.p.be, 1.0)
        self.assertLessEqual(soma_garantias(pol.p), SOMA_GARANTIAS + 1e-9)

    def test_af4_cede_so_o_necessario(self):
        pol = PoliticaQoS()
        correr(pol, medida(af4=7.0, af41=600, af42=120), 40)
        correr(pol, medida(ef=1.0, af4=7.0, ef_desc=40), pol.ef_subir_s)
        self.assertEqual(pol.p.ef, 1.25)
        # 9 - 1,25 (EF) - 0,5 (LE) - 1 (BE mínimo) = 6,25 -> 6 (passos de 0,5)
        self.assertEqual(pol.p.af4, 6.0)


class AF4(unittest.TestCase):
    def test_sobe_com_af42_dentro_das_garantias(self):
        pol = PoliticaQoS()
        correr(pol, medida(af4=6.5, af41=600, af42=120), 30)
        self.assertGreater(pol.p.af4, 5.0)
        self.assertLessEqual(soma_garantias(pol.p), SOMA_GARANTIAS + 1e-9)
        self.assertGreaterEqual(pol.p.be, 1.0)

    def test_rajadas_abaixo_do_contrato_nao_sobem(self):
        """Vídeo a 4 Mbit/s (contrato 5) com remarcação AF42 por rajadas: subir o débito não
        resolve, o AF4 fica no contrato."""
        pol = PoliticaQoS()
        alts = correr(pol, medida(af4=4.0, af41=350, af42=80), 30)
        self.assertEqual([a for a in alts if a.parametro == "af4"], [])
        self.assertEqual(pol.p.af4, 5.0)

    def test_desce_quando_o_video_para(self):
        pol = PoliticaQoS()
        correr(pol, medida(af4=6.5, af41=600, af42=120), 30)
        correr(pol, medida(af4=0.0), 80)
        self.assertEqual(pol.p.af4, 5.0)
        self.assertEqual(pol.p.be, 2.0)


class Detetor(unittest.TestCase):
    def test_confirma_em_duas_janelas_e_esquece(self):
        d = DetetorLimiar(100, janelas=2, esquecer=3)
        self.assertEqual(d.passo({"a": 500}), set())
        self.assertEqual(d.passo({"a": 500}), {"a"})
        self.assertEqual(d.passo({"a": 500}), set(), "não volta a reportar")
        for _ in range(3):
            d.passo({})
        self.assertNotIn("a", d.confirmadas)

    def test_pico_isolado_ignorado(self):
        d = DetetorLimiar(100, janelas=2)
        for v in (500, 10, 500, 10):
            self.assertEqual(d.passo({"a": v}), set())


class SFlow(unittest.TestCase):
    def test_interpreta_flow_sample(self):
        eth = bytes.fromhex("020000000001" "020000000002" "0800")
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0,
                         socket.inet_aton("10.1.9.66"), socket.inet_aton("10.0.0.13"))
        udp = struct.pack("!HHHH", 1234, 9999, 8, 0)
        h = eth + ip + udp
        h += b"\0" * (-len(h) % 4)
        reg = struct.pack("!4I", 1, 60, 4, len(eth + ip + udp)) + h
        rec = struct.pack("!II", 1, len(reg)) + reg
        fs = struct.pack("!8I", 1, 7, 64, 6400, 0, 29, 30, 1) + rec
        amostra = struct.pack("!II", 1, len(fs)) + fs
        dg = struct.pack("!II4sIIII", 5, 1, socket.inet_aton("127.0.0.1"), 0, 1, 1000, 1) + amostra
        (a,) = interpretar(dg)
        self.assertEqual((a.entrada, a.taxa, a.ip_origem, a.ip_destino, a.proto, a.porta_destino),
                         (29, 64, "10.1.9.66", "10.0.0.13", 17, 9999))

    def test_agrega_por_destino(self):
        """A resposta do A2 compara os pacotes de cada destino para o cliente com os enviados."""
        c = ColetorSFlow()
        for _ in range(10):      # cliente -> servidor (porta do cliente, ifindex 5)
            c.registar(Amostra(5, 0, 64, 1242, ip_origem="10.0.0.23", ip_destino="10.1.3.10", proto=6))
        for _ in range(5):       # ACKs servidor -> cliente (uplink do sw-acesso, ifindex 9)
            c.registar(Amostra(9, 0, 64, 66, ip_origem="10.1.3.10", ip_destino="10.0.0.23", proto=6))
        dt, agg = c.janela()
        env = agg[(5, "10.0.0.23")]
        rec = agg[(9, "10.1.3.10")].por_destino["10.0.0.23"]
        self.assertEqual(env.por_destino, {"10.1.3.10": 640})
        self.assertAlmostEqual(rec / env.pacotes, 0.5)


if __name__ == "__main__":
    unittest.main()
