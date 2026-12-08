import json
import subprocess
import sys
import unittest
from datetime import timedelta
from pathlib import Path

from ML.triage import carregar_eventos, normalizar_wazuh, triar

ROOT = Path(__file__).resolve().parents[1]
EVENTOS = ROOT / "demo" / "auth-events.jsonl"


class TriageTests(unittest.TestCase):
    def test_replay_com_repeticao_e_caso_benigno(self):
        args = [sys.executable, str(ROOT / "ML" / "triage.py"), str(EVENTOS)]
        primeira = subprocess.check_output(args)
        self.assertEqual(primeira, subprocess.check_output(args))
        resultado = json.loads(primeira)
        self.assertEqual(resultado["eventos_unicos"], 6)
        self.assertEqual(resultado["total_casos"], 1)
        caso, = resultado["casos"]
        self.assertEqual(caso["host"], "dev-01")
        self.assertEqual(caso["intervalo_entre_evidencias_segundos"], 180)
        self.assertEqual([e["id"] for e in caso["evidencias"]],
                         ["evt-01", "evt-02", "evt-03", "evt-04"])

    def test_eventos_fora_da_janela(self):
        resultado = triar(carregar_eventos(EVENTOS), timedelta(minutes=1), 3)
        self.assertEqual(resultado["total_casos"], 0)

    def test_normalizacao_de_alerta_do_wazuh(self):
        alerta = {"id": "abc", "timestamp": "2026-01-01T12:00:00Z",
                  "rule": {"groups": ["authentication_failed"]},
                  "data": {"dstuser": "demo"}, "agent": {"name": "dev-01"}}
        self.assertEqual(normalizar_wazuh(alerta),
                         {"id": "abc", "timestamp": alerta["timestamp"], "host": "dev-01",
                          "user": "demo", "outcome": "failure"})
        self.assertIsNone(normalizar_wazuh({"rule": {"groups": ["syscheck"]}}))
