"""Focused regression tests for Person 2 URL matching semantics.
Run from the project root: python test_person2_url_matching.py
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "network"))

import zeek_detection_engine as engine  # noqa: E402


class Person2URLMatchingTests(unittest.TestCase):
    def setUp(self):
        self.url_ioc = {
            "id": "test-url-1",
            "ioc": "https://evil.example/malware.exe",
            "ioc_type": "url",
            "source": "synthetic-test",
            "normalized_type": "url",
            "matching_value": "https://evil.example/malware.exe",
            "is_derived": False,
            "original_ioc_ref": "test-ref-1",
        }
        self.base_event = {
            "uid": "C-TEST-1",
            "timestamp": 1,
            "timestamp_unix": 1,
            "host": "evil.example",
            "src_ip": "10.0.0.10",
            "dst_ip": "192.0.2.10",
        }

    def test_host_only_is_context_not_detection(self):
        event = {**self.base_event, "uri": "/different-path"}
        detections, coverage, contexts = engine.match_iocs(
            [self.url_ioc], {"http.log": [event]}
        )
        self.assertEqual(detections, [])
        self.assertEqual(len(contexts), 1)
        self.assertEqual(contexts[0]["match_type"], "URL_HOST_CONTEXT")
        self.assertEqual(coverage["totals"]["matched"], 0)
        self.assertEqual(coverage["totals"]["unmatched"], 1)

    def test_exact_full_url_is_detection(self):
        event = {**self.base_event, "uid": "C-TEST-2", "uri": "/malware.exe"}
        detections, coverage, contexts = engine.match_iocs(
            [self.url_ioc], {"http.log": [event]}
        )
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["match_type"], "EXACT_FULL_URL")
        self.assertEqual(contexts, [])
        self.assertEqual(coverage["totals"]["matched"], 1)
        self.assertEqual(coverage["totals"]["unmatched"], 0)

    def test_derived_observable_is_context_not_detection(self):
        derived_ioc = {
            **self.url_ioc,
            "normalized_type": "domain",
            "matching_value": "evil.example",
            "is_derived": True,
        }
        event = {**self.base_event, "uri": "/different-path"}
        detections, _coverage, contexts = engine.match_iocs(
            [self.url_ioc, derived_ioc], {"http.log": [event]}
        )
        self.assertEqual(detections, [])
        self.assertIn(
            "DERIVED_URL_OBSERVABLE_CONTEXT",
            [context["match_type"] for context in contexts],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
