"""Testes das contas do painel (monitor/fontes.py), sem rede nem Streamlit."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "monitor"))
import fontes as f  # noqa: E402

EXPORTADOR = """# TYPE qosi_fw_pacotes_total counter
qosi_fw_pacotes_total{{contador="estabelecidas"}} {est}
qosi_fw_pacotes_total{{contador="bloqueados"}} {bloq}
qosi_fw_pacotes_total{{contador="sem_sessao"}} {sem}
qosi_regra_pacotes_total{{vnf="po",regra="ef"}} {ef_pk}
qosi_regra_descartes_total{{vnf="po",regra="ef"}} {ef_dr}
qosi_regra_descartes_total{{vnf="po",regra="le_cli_bulk1"}} {le1}
qosi_regra_descartes_total{{vnf="po",regra="le_cli_bulk2"}} {le2}
qosi_regra_descartes_total{{vnf="cl",regra="desc_ef"}} 0
qosi_vnf_pacotes_total{{vnf="fw",interface="eth0",sentido="tx"}} {fw0}
qosi_vnf_pacotes_total{{vnf="fw",interface="eth1",sentido="tx"}} {fw1}
qosi_vnf_pacotes_total{{vnf="fw",interface="eth1",sentido="rx"}} 999999
qosi_sc_bytes_total{{classe="ef"}} {ef_b}
qosi_sc_pacotes_total{{classe="ef"}} {ef_sc}
qosi_sc_descartes_total{{classe="ef"}} {ef_scd}
qosi_sc_fila_bytes{{classe="ef"}} 3000
qosi_ovs_pacotes_total{{entrada="r2",acao="encaminha"}} {r2}
qosi_ovs_pacotes_total{{entrada="r2",acao="drop"}} {a1}
qosi_gargalo_fila_bytes{{sentido="descendente"}} 125000
"""


def leitura(t, **v):
    base = dict(est=0, bloq=0, sem=0, ef_pk=0, ef_dr=0, le1=0, le2=0, fw0=0, fw1=0, ef_b=0, ef_sc=0,
                ef_scd=0, r2=0, a1=0)
    base.update(v)
    return {"t": t, "m": f.prometheus(EXPORTADOR.format(**base)), "estado": None}


class TestPrometheus(unittest.TestCase):
    def test_labels_e_valores(self):
        m = f.prometheus('a_total{x="1",y="dois"} 3\n# TYPE b gauge\nb 2.5\nlixo\n')
        self.assertEqual(m, [("a_total", {"x": "1", "y": "dois"}, 3.0), ("b", {}, 2.5)])

    def test_soma_e_por(self):
        m = f.prometheus('a{v="po",r="x"} 1\na{v="po",r="y"} 2\na{v="cl",r="x"} 4\n')
        self.assertEqual(f.soma(m, "a", v="po"), 3)
        self.assertEqual(f.por(m, "a", "v"), {"po": 3, "cl": 4})


class TestCadeia(unittest.TestCase):
    def setUp(self):
        self.a = leitura(100, fw0=1000, fw1=2000, bloq=10, sem=5, ef_dr=0, le1=0, r2=500, a1=0)
        self.b = leitura(102, fw0=1400, fw1=2600, bloq=210, sem=25, ef_dr=20, le1=30, le2=10, r2=900, a1=8000)
        self.nos = {n["nome"]: n for n in f.cadeia(self.a, self.b)}

    def test_ordem(self):
        self.assertEqual(list(self.nos), ["ovs-sn", "fw", "cl", "po", "sc", "gargalo", "sw-acesso"])

    def test_vnf_encaminhados_sao_tx_das_duas_interfaces(self):
        self.assertEqual(self.nos["fw"]["encaminhados_pps"], (400 + 600) / 2)
        self.assertEqual(self.nos["fw"]["encaminhados_total"], 4000)

    def test_descartes_da_firewall_por_motivo(self):
        fw = self.nos["fw"]
        self.assertEqual(fw["descartados_pps"], (200 + 20) / 2)
        self.assertEqual(fw["detalhe"]["sem autorização"], 100)
        self.assertEqual(fw["detalhe"]["sem sessão"], 10)

    def test_policer_por_classe(self):
        po = self.nos["po"]
        self.assertEqual(po["descartados_pps"], (20 + 30 + 10) / 2)
        self.assertEqual(po["detalhe"]["excesso LE (bulk)"], 20)
        self.assertEqual(po["detalhe"]["excesso EF (VoIP)"], 10)

    def test_bloqueio_a1_no_ovs(self):
        self.assertEqual(self.nos["ovs-sn"]["descartados_pps"], 4000)
        self.assertEqual(self.nos["ovs-sn"]["encaminhados_pps"], 200)

    def test_contador_que_recomeca_nao_da_taxa_negativa(self):
        c = leitura(104, fw0=10, fw1=10)
        nos = {n["nome"]: n for n in f.cadeia(self.b, c)}
        self.assertIsNone(nos["fw"]["encaminhados_pps"])

    def test_primeira_leitura_sem_taxas(self):
        nos = {n["nome"]: n for n in f.cadeia(None, self.a)}
        self.assertIsNone(nos["fw"]["encaminhados_pps"])
        self.assertEqual(nos["fw"]["encaminhados_total"], 3000)


class TestClasses(unittest.TestCase):
    def test_debito_descartes_perdas(self):
        a = leitura(10, ef_b=0, ef_sc=0, ef_scd=0, ef_dr=0)
        b = leitura(12, ef_b=250_000, ef_sc=1800, ef_scd=40, ef_dr=160)
        ef = f.classes(a, b)["ef"]
        self.assertAlmostEqual(ef["mbps"], 1.0)
        self.assertEqual(ef["descartes_pps"], (160 + 40) / 2)
        self.assertAlmostEqual(ef["perdas_pct"], 100 * 200 / 2000)
        self.assertEqual(ef["fila_kb"], 3.0)
        self.assertAlmostEqual(ef["atraso_ms"], 3.0 * 8 / 1.0)   # 3 KB a 1 Mbit/s = 24 ms

    def test_fila_gargalo_em_ms(self):
        self.assertAlmostEqual(f.fila_gargalo_ms(leitura(1)), 125000 * 8 / 10e6 * 1000)


class TestEventosResultados(unittest.TestCase):
    def test_eventos(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "eventos.jsonl"
            p.write_text(json.dumps({"t": 1, "tipo": "a1_bloqueio", "msg": "x"}) + "\nlixo\n"
                         + json.dumps({"t": 2, "tipo": "sessao_iniciada"}) + "\n")
            evs = f.eventos(p)
        self.assertEqual([(e["categoria"], e["acao"]) for e in evs], [("A1", "bloqueio"), ("sessões", "login")])

    def test_resumo_faz_media_das_repeticoes(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "x").mkdir()
            (Path(d) / "x" / "resumo.csv").write_text(
                "config,repeticao,voip_atraso_p50_ms,video_mbps\nC0,1,100,3\nC0,2,120,nan\nC2,1,2,4\n")
            self.assertEqual([(p.name, t) for p, t in f.resultados(d)], [("x", "cenario")])
            r = f.resumo(Path(d) / "x")
        self.assertEqual(r["C0"], {"voip_atraso_p50_ms": 110, "video_mbps": 3})
        self.assertEqual(r["C2"]["video_mbps"], 4)

    def test_experiencias_media_ic(self):
        with tempfile.TemporaryDirectory() as d:
            e = Path(d) / "exp-1" / "carga"
            e.mkdir(parents=True)
            (e / "resumo.csv").write_text(
                "variante,config,metrica,media,ic95,n,valores\n"
                "C0@90%,C0,voip_p95_ms,120,8,5,1;2\nC0@50%,C0,voip_p95_ms,3,nan,1,3\n"
                "C3@50%,C3,voip_p95_ms,2,0.5,5,2\n")
            (e / "resumo.txt").write_text("E2 carga: média ± IC 95 %\n")
            (Path(d) / "exp-1" / "a1").mkdir()
            self.assertEqual([(p.name, t) for p, t in f.resultados(d)], [("exp-1", "experiencias")])
            self.assertEqual([r for r, _ in f.experiencias(Path(d) / "exp-1")], ["E2 carga"])
            linhas = f.resumo_exp(e)
        self.assertEqual([x["variante"] for x in linhas], ["C0@50%", "C0@90%", "C3@50%"])
        self.assertIsNone(linhas[0]["ic95"])
        self.assertEqual((linhas[1]["media"], linhas[1]["ic95"], linhas[1]["n"]), (120, 8, 5))
        self.assertEqual(f.carga("C0@110%"), 110)
        self.assertIsNone(f.carga("C3"))


if __name__ == "__main__":
    unittest.main()
