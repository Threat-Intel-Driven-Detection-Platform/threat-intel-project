import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "network"))
from zeek_detection_engine import match_iocs, normalize_domain, parse_ip_port, parse_url


def make_ioc(value, kind, ident=None, derived=False):
    return {
        "id": ident or value, "ioc": value, "ioc_type": kind,
        "normalized_type": kind, "matching_value": value,
        "source": "SYNTHETIC_TEST", "original_ioc_ref": "ref-" + (ident or value),
        "is_derived": derived,
    }


def conn(src="192.0.2.10", sport=50000, dst="198.51.100.20", dport=443):
    return {
        "timestamp": "2026-11-26T12:00:00+00:00", "timestamp_unix": 1795694400.0,
        "uid": "C-1", "id.orig_h": src, "id.orig_p": sport,
        "id.resp_h": dst, "id.resp_p": dport, "proto": "tcp",
        "conn_state": "SF", "src_ip": src, "src_port": sport,
        "dst_ip": dst, "dst_port": dport,
    }


class Person2EngineTests(unittest.TestCase):
    def test_normalization_and_strict_ip_port(self):
        self.assertEqual(normalize_domain("Sub.Example.COM."), "sub.example.com")
        self.assertEqual(parse_ip_port("192.0.2.2:443"), ("192.0.2.2", 443))
        self.assertIsNone(parse_ip_port("192.0.2.2:70000"))
        self.assertEqual(parse_url("https://example.com/a").get("port"), 443)
        from zeek_detection_engine import normalize_type
        self.assertEqual(normalize_type("md5_hash"), "md5")
        self.assertEqual(normalize_type("sha1_hash"), "sha1")
        self.assertEqual(normalize_type("sha256_hash"), "sha256")

    def test_directional_ip_and_endpoint_pair_matching(self):
        iocs = [make_ioc("198.51.100.20", "ip"), make_ioc("198.51.100.20:443", "ip_port")]
        found, _, _ = match_iocs(iocs, {"conn.log": [conn()]})
        self.assertEqual({d["matched_field"] for d in found},
                         {"id.resp_h", "id.resp_h:id.resp_p"})
        self.assertTrue(all(d["evidence_log"] == "conn.log" and d["uid"] == "C-1"
                            for d in found))

    def test_ip_port_never_cross_pairs_endpoints(self):
        found, _, _ = match_iocs([make_ioc("198.51.100.20:50000", "ip_port")],
                                  {"conn.log": [conn()]})
        self.assertEqual(found, [])

    def test_dns_exact_and_label_boundary_subdomain(self):
        logs = {"dns.log": [
            {"query": "a.b.evil.example", "answers": [], "uid": "D-1"},
            {"query": "notevil.example", "answers": [], "uid": "D-2"},
        ]}
        found, _, _ = match_iocs([make_ioc("evil.example", "domain")], logs)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["match_type"], "SUBDOMAIN_OF_IOC_DOMAIN")

    def test_url_host_and_full_url_are_distinguished(self):
        ioc = make_ioc("http://evil.example/payload.exe", "url")
        event = {"host": "evil.example", "uri": "/other", "uid": "H-1"}
        host_only, coverage, _ = match_iocs([ioc], {"http.log": [event]})
        self.assertEqual(host_only, [])
        self.assertEqual(coverage["totals"].get("matched", 0), 0)
        full, _, _ = match_iocs([ioc], {"http.log": [{**event, "uri": "/payload.exe"}]})
        self.assertIn("EXACT_FULL_URL", [d["match_type"] for d in full])

    def test_hash_requires_files_log_and_reports_missing_as_unsupported(self):
        ioc = make_ioc("a" * 32, "md5")
        absent, cov_absent, _ = match_iocs([ioc], {"conn.log": []})
        self.assertEqual(absent, [])
        self.assertEqual(cov_absent["totals"]["unsupported"], 1)
        found, coverage, _ = match_iocs([ioc], {"files.log": [{"md5": "a" * 32, "fuid": "F1"}]})
        self.assertEqual(found[0]["match_type"], "EXACT_MD5_FILE_HASH")
        self.assertEqual(coverage["totals"]["matched"], 1)

    def test_derived_observables_do_not_expand_original_denominator(self):
        original = make_ioc("http://evil.example/payload", "url", ident="parent")
        derived = make_ioc("evil.example", "domain", ident="parent", derived=True)
        derived["ioc"] = original["ioc"]
        detections, coverage, contexts = match_iocs(
            [original, derived], {"dns.log": [{"query": "evil.example"}]}
        )
        self.assertEqual(detections, [])
        self.assertEqual(len(contexts), 1)
        self.assertEqual(contexts[0]["match_type"], "DERIVED_URL_OBSERVABLE_CONTEXT")
        self.assertEqual(coverage["totals"]["total"], 1)
        self.assertEqual(coverage["totals"]["unsupported"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
