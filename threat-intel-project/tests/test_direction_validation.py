"""
Direction and field-isolation tests for the project's actual IOC matcher.

Run from project root:
    python -m unittest tests.test_direction_validation -v

All fixtures are synthetic and in-memory. No database or result files are changed.
"""
import sys
import unittest
from pathlib import Path

NETWORK_DIR = Path(__file__).resolve().parents[1] / "network"
sys.path.insert(0, str(NETWORK_DIR))

from ioc_matcher import run_matching  # noqa: E402


def ioc(value, kind, source="SYNTHETIC_TEST"):
    return {
        "id": f"test-{kind}-{value}",
        "ioc": value,
        "ioc_type": kind,
        "source": source,
        "threat_type": "test",
        "malware": None,
        "confidence": None,
    }


def conn(src_ip="192.0.2.10", src_port=50000,
         dst_ip="198.51.100.20", dst_port=443):
    return {
        "timestamp": "2026-11-26T12:00:00Z",
        "timestamp_unix": 1795694400.0,
        "uid": "C-TEST-1",
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": "tcp",
        "conn_state": "SF",
    }


def dns(domain="query.example", answers=None):
    return {
        "timestamp": "2026-11-26T12:00:00Z",
        "timestamp_unix": 1795694400.0,
        "uid": "D-TEST-1",
        "src_ip": "192.0.2.10",
        "src_port": 53000,
        "dst_ip": "192.0.2.53",
        "dst_port": 53,
        "protocol": "udp",
        "domain": domain,
        "answers": answers or [],
    }


def run(iocs, dns_records=None, conn_records=None):
    return run_matching(
        iocs,
        dns_records or [],
        conn_records or [],
        verbose=False,
    )


class DirectionValidationTests(unittest.TestCase):
    def test_standalone_ip_detects_destination_with_correct_field(self):
        matches = run(
            [ioc("198.51.100.20", "ipv4")],
            conn_records=[conn()],
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_field"], "dst_ip")
        self.assertEqual(matches[0]["matched_value"], "198.51.100.20")

    def test_standalone_ip_detects_source_with_correct_field(self):
        matches = run(
            [ioc("192.0.2.10", "ipv4")],
            conn_records=[conn()],
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_field"], "src_ip")
        self.assertEqual(matches[0]["matched_value"], "192.0.2.10")

    def test_ip_port_matches_destination_ip_and_destination_port_pair(self):
        matches = run(
            [ioc("198.51.100.20:443", "ip:port")],
            conn_records=[conn()],
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_field"], "dst_ip:dst_port")
        self.assertEqual(matches[0]["matched_value"], "198.51.100.20:443")

    def test_ip_port_matches_source_ip_and_source_port_pair(self):
        matches = run(
            [ioc("192.0.2.10:50000", "ip:port")],
            conn_records=[conn()],
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_field"], "src_ip:src_port")
        self.assertEqual(matches[0]["matched_value"], "192.0.2.10:50000")

    def test_ip_port_does_not_cross_pair_ip_with_other_endpoint_port(self):
        matches = run(
            [ioc("198.51.100.20:50000", "ip:port")],
            conn_records=[conn()],
        )
        self.assertEqual(matches, [])

    def test_domain_matches_dns_domain_field_only(self):
        matches = run(
            [ioc("evil.example", "domain")],
            dns_records=[dns(domain="evil.example")],
            conn_records=[conn()],
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["event_type"], "dns")
        self.assertEqual(matches[0]["matched_field"], "domain")

    def test_domain_text_in_unrelated_dns_answer_does_not_match(self):
        matches = run(
            [ioc("evil.example", "domain")],
            dns_records=[dns(domain="benign.example", answers=["evil.example"])],
        )
        self.assertEqual(matches, [])

    def test_ip_matches_dns_answer_not_dns_endpoint_fields(self):
        matches = run(
            [ioc("203.0.113.77", "ipv4")],
            dns_records=[dns(domain="benign.example", answers=["203.0.113.77"])],
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_field"], "answer")
        self.assertEqual(matches[0]["matched_value"], "203.0.113.77")

    def test_subdomain_match_requires_label_boundary(self):
        positive = run(
            [ioc("evil.example", "domain")],
            dns_records=[dns(domain="a.b.evil.example")],
        )
        negative = run(
            [ioc("evil.example", "domain")],
            dns_records=[dns(domain="notevil.example")],
        )
        self.assertEqual(len(positive), 1)
        self.assertEqual(
            positive[0]["match_type"], "SUBDOMAIN_OF_IOC_DOMAIN"
        )
        self.assertEqual(negative, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
