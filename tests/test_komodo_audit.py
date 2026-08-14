#!/usr/bin/env python3
import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "komodo-audit.py"
SPEC = importlib.util.spec_from_file_location("komodo_audit", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class KomodoAuditTests(unittest.TestCase):
    def test_pagination_reads_until_cursor(self):
        pages = {
            0: {"updates": [{"start_ts": 30}, {"start_ts": 20}], "next_page": 1},
            1: {"updates": [{"start_ts": 10}, {"start_ts": 5}], "next_page": None},
        }
        original = MODULE.read_api
        try:
            MODULE.read_api = lambda _kind, params: pages[params["page"]]
            self.assertEqual(
                [item["start_ts"] for item in MODULE.fetch_new(10)],
                [30, 20],
            )
        finally:
            MODULE.read_api = original

    def test_corrupt_state_fails_closed(self):
        original = MODULE.STATE
        try:
            with tempfile.TemporaryDirectory() as directory:
                MODULE.STATE = str(pathlib.Path(directory) / "state.json")
                pathlib.Path(MODULE.STATE).write_text("{", encoding="utf-8")
                with self.assertRaises(SystemExit):
                    MODULE.load_state()
        finally:
            MODULE.STATE = original


if __name__ == "__main__":
    unittest.main()
