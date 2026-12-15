import json
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

import sys
sys.path.insert(0, str(ROOT / "scripts"))

import generator
import verify_pipeline as verifier


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.base = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def test_mixed_mode_contains_normal_and_detectable_attack(self):
        events = generator.generate_events("mixed", 12, 42, self.base)
        attacks = [event for event in events if event["scenario"] == "brute_force"]
        self.assertEqual(len(events), 12)
        self.assertEqual(len(attacks), 7)
        self.assertTrue(all(event["outcome"] == "failure" for event in attacks))
        self.assertIn("normal", {event["scenario"] for event in events})

    def test_generator_is_deterministic(self):
        first = generator.generate_events("password-spray", 6, 42, self.base)
        second = generator.generate_events("password-spray", 6, 42, self.base)
        self.assertEqual(first, second)
        self.assertEqual(6, len({event["username"] for event in first}))

    def test_cli_writes_valid_jsonl(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "events.jsonl"
            result = generator.main([
                "--mode", "brute-force", "--count", "7", "--seed", "7",
                "--base-time", "2026-01-01T00:00:00Z", "--output", str(output),
            ])
            records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(0, result)
            self.assertEqual(7, len(records))
            self.assertTrue(all(record["source_ip"] == "203.0.113.200" for record in records))

    def test_cli_replacement_rotates_file_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "events.jsonl"
            common = ["--count", "7", "--base-time", "2026-01-01T00:00:00Z", "--output", str(output)]
            generator.main(["--mode", "normal", *common])
            first_identity = output.stat().st_ino

            generator.main(["--mode", "brute-force", *common])
            records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]

            self.assertNotEqual(first_identity, output.stat().st_ino)
            self.assertEqual(7, len(records))
            self.assertTrue(all(record["scenario"] == "brute_force" for record in records))


    def test_mixed_counts_and_minimum(self):
        for count in (1, 12, 13, 19):
            events = generator.generate_events("mixed", count, 42, self.base)
            self.assertEqual(len(events), max(12, count))
        self.assertEqual(len(generator.generate_events("mixed", 12, 42, self.base, legacy_count=True)), 13)

    def test_recent_window_and_run_tag(self):
        with tempfile.TemporaryDirectory() as scratch, patch.object(generator, "datetime") as clock:
            clock.now.return_value = self.base
            path = Path(scratch) / "events.jsonl"
            generator.main(["--output", str(path), "--count", "101", "--run-id", RUN])
            records = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual({row["run_id"] for row in records}, {RUN})
            times = [datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")) for row in records]
            self.assertEqual(times, sorted(set(times)))
            self.assertLessEqual((self.base - times[0]).total_seconds(), 245)
            self.assertLess(times[-1], self.base)


RUN = "12345678-1234-4123-8123-123456789abc"


class VerificationTests(unittest.TestCase):
    def test_stale_records_and_last_attempt_do_not_sleep(self):
        def stale(_, query):
            return [] if f'run_id="{RUN}"' in query else [{"value": [0, "9"]}]
        with patch.object(verifier, "query_loki", side_effect=stale), patch("time.sleep") as sleep:
            with self.assertRaises(RuntimeError):
                verifier.verify("unused", 1, 2, run_id=RUN)
            sleep.assert_not_called()
            self.assertEqual(verifier.verify("unused", 1, 2), (9, 9))

    def test_malformed_and_delayed_then_successful(self):
        replies = [[{"value": []}], [], [], [{"value": [0, "12"]}], [{"value": [0, "7"]}]]
        with patch.object(verifier, "query_loki", side_effect=replies), patch("time.sleep") as sleep:
            self.assertEqual(verifier.verify("unused", 3, 0.01), (12, 7))
            self.assertEqual(sleep.call_count, 2)

    def test_wrong_result_type_and_missing_sample_time_do_not_pass(self):
        for result_type, timestamp in (("streams", 1), ("vector", None), ("vector", True)):
            reply = {"status": "success", "data": {
                "resultType": result_type, "result": [{"value": [timestamp, "7"]}],
            }}
            with self.subTest(reply=reply), patch.object(verifier, "request_json", return_value=reply):
                with self.assertRaises(RuntimeError):
                    verifier.verify("unused", 1, 0, run_id=RUN)

    def test_valid_loki_vector_response(self):
        reply = {"status": "success", "data": {
            "resultType": "vector", "result": [{"metric": {}, "value": [1767225600.25, "7"]}],
        }}
        with patch.object(verifier, "request_json", return_value=reply):
            self.assertEqual(verifier.verify("unused", 1, 0, run_id=RUN), (7, 7))

    def test_cli_distinguishes_verification_failure_from_invalid_arguments(self):
        with patch.object(sys, "argv", ["verify_pipeline.py", "--attempts", "1"]), \
                patch.object(verifier, "query_loki", return_value=[]):
            self.assertEqual(verifier.main(), 1)
        with patch.object(sys, "argv", ["verify_pipeline.py", "--attempts", "0"]):
            with self.assertRaises(SystemExit) as raised:
                verifier.main()
            self.assertEqual(raised.exception.code, 2)

    def test_invalid_request_and_counts(self):
        for raw in ("nan", "-1", "2.5", "inf"):
            with self.assertRaises(ValueError):
                verifier.scalar_count([{"value": [0, raw]}])
        with self.assertRaises(ValueError):
            verifier.verify("unused", 1, 0, run_id="invalid")
        with patch.object(verifier, "request_json", return_value={"status": "success"}):
            with self.assertRaises(ValueError):
                verifier.query_loki("unused", "query")


class ConfigurationTests(unittest.TestCase):
    def test_dashboard_is_valid_and_contains_detection_query(self):
        dashboard = json.loads((ROOT / "grafana/provisioning/dashboards/siem-dashboard.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(dashboard["panels"]), 6)
        expressions = json.dumps(dashboard)
        self.assertIn("brute_force", expressions)
        self.assertIn("count_over_time", expressions)

    def test_images_are_version_pinned_and_ports_are_local(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn(":latest", compose)
        self.assertEqual(3, compose.count('"127.0.0.1:'))
        self.assertIn("grafana/alloy:v1.19.2", compose)
        self.assertIn("grafana/loki:3.7.8", compose)
        self.assertIn("grafana/grafana:13.2.2", compose)

    def test_alloy_does_not_promote_high_cardinality_fields(self):
        config = (ROOT / "alloy/config.alloy").read_text(encoding="utf-8")
        labels = config.split('stage.labels {', 1)[1].split('}', 2)[0]
        self.assertNotIn("source_ip", labels)
        self.assertNotIn("username", labels)


if __name__ == "__main__":
    unittest.main()
