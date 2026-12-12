#!/usr/bin/env python3
import importlib.util
import pathlib
import tempfile
import unittest
from unittest.mock import patch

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

    def test_heartbeat_advances_after_valid_poll_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            heartbeat = root / "audit.last"
            with patch.multiple(MODULE, STATE=str(root / "state.json"),
                                OUT=str(root / "audit.log"), HEARTBEAT=str(heartbeat),
                                API_KEY="example", API_SECRET="example", create=True):
                with patch.object(MODULE, "read_api", return_value={"updates": []}):
                    MODULE.main()  # Successful first-run seed without historical events.
                self.assertGreater(int(heartbeat.read_text()), 0)
                heartbeat.write_text("1")
                with patch.object(MODULE, "read_api", return_value={"updates": []}):
                    MODULE.main()  # Successful quiet poll must also refresh health.
                self.assertGreater(int(heartbeat.read_text()), 1)
                heartbeat.write_text("1")
                state = (root / "state.json").read_text()
                for bad_response in (
                    {"error": "temporarily unavailable"},
                    {"updates": {}},
                    {"updates": [{"start_ts": 45}, {"operation": "Deploy"}], "next_page": 1},
                    {"updates": [{"start_ts": True}]},
                    {"updates": [{"start_ts": 45}, {"start_ts": 253_402_300_800_000}]},
                ):
                    with self.subTest(response=bad_response):
                        with patch.object(MODULE, "read_api", return_value=bad_response):
                            with self.assertRaises(SystemExit):
                                MODULE.main()
                        self.assertEqual(heartbeat.read_text(), "1")
                        self.assertEqual((root / "state.json").read_text(), state)
                        self.assertEqual((root / "audit.log").read_text(), "")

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
