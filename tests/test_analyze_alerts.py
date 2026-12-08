import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

from ML import analyze_alerts


def resposta_vazia():
    return {
        "timed_out": False, "_shards": {"failed": 0},
        "hits": {"total": {"value": 0}},
        "aggregations": {
            chave: {"buckets": []}
            for chave in ("por_nivel", "por_regra", "por_agente", "por_mitre")
        },
    }


class IndexerTests(unittest.TestCase):
    def test_busca_vazia_valida(self):
        self.assertIn("Alertas nas últimas 24h: 0",
                      analyze_alerts.formatar_resumo(resposta_vazia(), 24))

    def test_busca_parcial(self):
        resposta = resposta_vazia()
        resposta["_shards"]["failed"] = 1
        with self.assertRaises(ValueError):
            analyze_alerts.formatar_resumo(resposta, 24)

    @patch.dict("os.environ", {"INDEXER_USER": "alert-reader",
                               "INDEXER_PASSWORD": "fixture-only"}, clear=True)
    @patch.object(analyze_alerts.requests, "post")
    def test_http_rejeitado_antes_da_rede(self, post):
        with patch("sys.argv", ["analyze_alerts", "--url", "http://localhost:9200"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as erro:
                analyze_alerts.main()
        self.assertEqual(erro.exception.code, 2)
        post.assert_not_called()

    @patch.dict("os.environ", {"INDEXER_USER": "alert-reader",
                               "INDEXER_PASSWORD": "fixture-only"}, clear=True)
    @patch.object(analyze_alerts.requests, "post")
    def test_https_e_resposta_validada(self, post):
        post.return_value = Mock(status_code=200)
        post.return_value.json.return_value = resposta_vazia()
        with patch("sys.argv", ["analyze_alerts"]), redirect_stdout(io.StringIO()):
            self.assertEqual(analyze_alerts.main(), 0)
        self.assertTrue(post.call_args.kwargs["verify"])
        self.assertFalse(post.call_args.kwargs["allow_redirects"])
