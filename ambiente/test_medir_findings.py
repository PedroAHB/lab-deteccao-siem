import unittest
from datetime import datetime, timezone

from medir_findings import linha, novos


def finding(id_, titulo):
    return {
        "_id": id_,
        "_source": {
            "event": {"start": "2026-12-23T12:04:15.5836255Z", "code": "1"},
            "wazuh": {"rule": {"id": "r1", "title": titulo}},
        },
    }


class MedirFindings(unittest.TestCase):
    def test_devolve_so_os_novos_e_sem_repetir(self):
        resposta = {"hits": {"hits": [finding("a", "A"), finding("b", "B"), finding("c", "C"), finding("c", "C")]}}
        self.assertEqual([f["_id"] for f in novos(resposta, {"a"})], ["b", "c"])

    def test_linha_traz_os_segundos_desde_o_evento(self):
        visto = datetime(2026, 12, 23, 12, 5, 0, 583625, tzinfo=timezone.utc)
        self.assertEqual(
            linha(finding("b", "Conta criada"), visto),
            "2026-12-23T12:05:00.583Z;2026-12-23T12:04:15.5836255Z;45.0;1;r1;Conta criada",
        )

    def test_finding_sem_codigo_nao_quebra(self):
        f = finding("b", "B")
        del f["_source"]["event"]["code"]
        visto = datetime(2026, 12, 23, 12, 4, 20, 583625, tzinfo=timezone.utc)
        self.assertIn(";5.0;;r1;B", linha(f, visto))


if __name__ == "__main__":
    unittest.main()
